//! Points the OS routing table at the tunnel for each peer's allowed_ips.
//!
//! Ordinary prefixes get a main-table route on the TUN device. A default
//! route (0.0.0.0/0 or ::/0) can't go in the main table: vpnd's own UDP
//! packets to the server would match it and loop into the tunnel. So, like
//! wg-quick, vpnd marks its socket and adds two policy rules:
//!
//!   from all lookup main suppress_prefixlength 0     main, minus its default
//!   not from all fwmark MARK lookup TABLE            everything else unmarked
//!
//! TABLE holds just "default dev tun". Marked packets (ours) skip both rules
//! and use the normal default route. This keeps working when the server's
//! endpoint changes, which a /32 host route wouldn't.
//!
//! macOS has no fwmark routing, so there a default route becomes the classic
//! split instead: 0.0.0.0/1 and 128.0.0.0/1 on the tunnel (each more specific
//! than the real default route, which stays untouched), plus a host route
//! for every peer endpoint via whatever reached it before. When a peer
//! roams, its new address gets a host route through the old default route
//! and the stale one goes. vpnd stays root on macOS and removes all of
//! these on exit.
//!
//! On Linux every route points at the TUN device, so the kernel deletes them when the
//! device goes away, which matters because vpnd drops the privilege to remove
//! anything itself. The two rules can outlive vpnd, but with TABLE empty
//! they only fall through, and the next start clears them.

use std::net::IpAddr;

use ipnet::IpNet;

use crate::config::Config;

pub const FWMARK: u32 = 0x7670;
pub const TABLE: u32 = 0x7670;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Main-table routes on the TUN device.
    pub routes: Vec<IpNet>,
    pub default_v4: bool,
    pub default_v6: bool,
    /// Where peers live. On macOS these need host routes that bypass the
    /// tunnel once it carries a default route.
    pub endpoints: Vec<IpAddr>,
}

impl Plan {
    pub fn has_default(&self) -> bool {
        self.default_v4 || self.default_v6
    }
}

pub fn plan(config: &Config) -> Plan {
    let own: Vec<IpNet> = config
        .interface
        .addresses
        .iter()
        .map(IpNet::trunc)
        .collect();
    let mut p = Plan::default();
    for net in config.peers.iter().flat_map(|peer| &peer.allowed_ips) {
        match net {
            IpNet::V4(n) if n.prefix_len() == 0 => p.default_v4 = true,
            IpNet::V6(n) if n.prefix_len() == 0 => p.default_v6 = true,
            // The interface address already brought its subnet's route.
            _ if own.iter().any(|o| o.contains(net)) => {}
            _ if p.routes.contains(net) => {}
            _ => p.routes.push(*net),
        }
    }
    p.endpoints = config
        .peers
        .iter()
        .filter_map(|peer| peer.endpoint.as_ref()?.as_addr().map(|e| e.ip()))
        .collect();
    p
}

/// What `apply` changed, to undo on exit where vpnd still can.
#[derive(Default)]
pub struct Installed {
    #[cfg(target_os = "macos")]
    macos: macos::State,
}

#[cfg(target_os = "linux")]
pub use linux::apply;
#[cfg(target_os = "macos")]
pub use macos::apply;

impl Installed {
    pub fn remove(self) {}

    /// Called when peers move. On macOS with a default route, each endpoint
    /// needs a host route around the tunnel, or vpnd's packets to it loop
    /// back in. Linux's fwmark already handles any address.
    pub fn update_endpoints(&mut self, endpoints: Vec<IpAddr>) {
        #[cfg(target_os = "macos")]
        self.macos.update_endpoints(endpoints);
        #[cfg(not(target_os = "macos"))]
        let _ = endpoints;
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use anyhow::{Context, Result};
    use route_manager::{Route, RouteManager};

    use super::{Installed, Plan};

    #[derive(Default)]
    pub struct State {
        ifname: String,
        /// Tunnel routes, including the /1 pairs.
        routes: Vec<Route>,
        /// Which address families have a tunnel default route and therefore
        /// need pinned host routes for peer endpoints.
        default_v4: bool,
        default_v6: bool,
        /// The default routes from before the tunnel took over, which is
        /// where a pinned endpoint's route points once the tunnel is up and
        /// a lookup only finds the tunnel.
        underlay: Vec<Route>,
        /// Endpoint host routes we added.
        pinned: HashMap<IpAddr, Route>,
    }

    impl State {
        fn needs_pin(&self, ep: IpAddr) -> bool {
            match ep {
                IpAddr::V4(_) => self.default_v4,
                IpAddr::V6(_) => self.default_v6,
            }
        }
    }

    /// Embeds the KAME interface scope id into bytes 2..4 of a link-local IPv6
    /// gateway, matching what macOS `route(8)` sends over PF_ROUTE.
    /// `route_manager` strips those bytes on read and copies `Ipv6Addr::octets`
    /// verbatim with `sin6_scope_id = 0` on write, so without this XNU rejects
    /// link-local IPv6 gateways (issue #72).
    fn scoped_gateway(gw: IpAddr, via: &Route) -> Option<IpAddr> {
        let IpAddr::V6(v6) = gw else {
            return Some(gw);
        };
        if !v6.is_unicast_link_local() {
            return Some(IpAddr::V6(v6));
        }
        let segs = v6.segments();
        if segs[1] != 0 {
            return Some(IpAddr::V6(v6));
        }
        let idx = via.if_index()?;
        let scope = u16::try_from(idx).ok().filter(|&s| s != 0)?;
        Some(IpAddr::V6(Ipv6Addr::new(
            segs[0], scope, segs[2], segs[3], segs[4], segs[5], segs[6], segs[7],
        )))
    }

    fn host_route(ep: IpAddr, via: &Route) -> Option<Route> {
        let host = Route::new(ep, if ep.is_ipv4() { 32 } else { 128 });
        match (via.gateway(), via.if_name()) {
            (Some(gw), _) if !gw.is_unspecified() => {
                let gw = scoped_gateway(gw, via)?;
                Some(host.with_gateway(gw))
            }
            (_, Some(name)) => Some(host.with_if_name(name.clone())),
            _ => None,
        }
    }

    /// Longest-prefix match among non-interface-scoped routes.
    /// `RouteManager::find_route` includes `RTF_IFSCOPE` routes (such as
    /// `default fe80::%utun0 UGcIg`), which macOS only uses for sockets bound
    /// to that interface and never for `vpnd`'s unbound UDP socket.
    fn pick_global_route(mut routes: Vec<Route>, dest: &IpAddr) -> Option<Route> {
        routes.sort_by(|a, b| b.cmp(a));
        routes
            .into_iter()
            .find(|r| !r.if_scope() && r.contains(dest))
    }

    fn find_global_route(rm: &mut RouteManager, dest: &IpAddr) -> std::io::Result<Option<Route>> {
        Ok(pick_global_route(rm.list()?, dest))
    }

    impl State {
        /// Adds a host route for `ep` if the tunnel would otherwise capture
        /// it. Before the tunnel routes exist, that's anything not already
        /// on a host route; after, anything whose lookup lands on the tunnel.
        fn pin(&mut self, rm: &mut RouteManager, ep: IpAddr, tunnel_up: bool) {
            let current = match find_global_route(rm, &ep) {
                Ok(Some(r)) => r,
                Ok(None) => return tracing::warn!(%ep, "no route to endpoint"),
                Err(e) => return tracing::warn!(%ep, %e, "looking up route to endpoint"),
            };
            let via = if current.if_name() == Some(&self.ifname) {
                let Some(d) = self
                    .underlay
                    .iter()
                    .find(|d| d.destination().is_ipv4() == ep.is_ipv4())
                else {
                    return tracing::warn!(%ep, "endpoint routed into the tunnel and no default route to send it by instead");
                };
                d.clone()
            } else if tunnel_up || current.prefix() == if ep.is_ipv4() { 32 } else { 128 } {
                // More specific than anything the tunnel adds already.
                return;
            } else {
                current
            };
            let Some(route) = host_route(ep, &via) else {
                return;
            };
            match rm.add(&route) {
                Ok(()) => {
                    tracing::info!(%ep, gateway = ?via.gateway(), interface = ?via.if_name(), "endpoint route added");
                    self.pinned.insert(ep, route);
                }
                Err(e) => tracing::warn!(%ep, %e, "couldn't add endpoint route"),
            }
        }

        pub fn update_endpoints(&mut self, endpoints: Vec<IpAddr>) {
            if !self.default_v4 && !self.default_v6 {
                return;
            }
            let mut rm = match RouteManager::new() {
                Ok(rm) => rm,
                Err(e) => return tracing::warn!(%e, "opening routing socket"),
            };
            for ep in &endpoints {
                if self.needs_pin(*ep) && !self.pinned.contains_key(ep) {
                    self.pin(&mut rm, *ep, true);
                }
            }
            let (default_v4, default_v6) = (self.default_v4, self.default_v6);
            self.pinned.retain(|ep, route| {
                let family_pinned = match ep {
                    IpAddr::V4(_) => default_v4,
                    IpAddr::V6(_) => default_v6,
                };
                if endpoints.contains(ep) && family_pinned {
                    return true;
                }
                match rm.delete(route) {
                    Ok(()) => tracing::info!(%ep, "endpoint route removed"),
                    Err(e) => tracing::warn!(%ep, %e, "couldn't remove endpoint route"),
                }
                false
            });
        }
    }

    impl Drop for State {
        fn drop(&mut self) {
            if self.pinned.is_empty() && self.routes.is_empty() {
                return;
            }
            let Ok(mut rm) = RouteManager::new() else {
                return;
            };
            for (_, route) in self.pinned.drain() {
                let _ = rm.delete(&route);
            }
            for route in self.routes.drain(..).rev() {
                // Routes on the utun device usually vanish with it already.
                let _ = rm.delete(&route);
            }
        }
    }

    pub async fn apply(plan: &Plan, ifname: &str) -> Result<Installed> {
        let mut rm = RouteManager::new().context("opening routing socket")?;
        let mut state = State {
            ifname: ifname.to_owned(),
            routes: Vec::new(),
            default_v4: plan.default_v4,
            default_v6: plan.default_v6,
            underlay: Vec::new(),
            pinned: HashMap::new(),
        };
        let on_tunnel = |dst: IpAddr, len: u8| Route::new(dst, len).with_if_name(ifname.to_owned());

        if plan.has_default() {
            for any in [
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ] {
                if let Ok(Some(d)) = find_global_route(&mut rm, &any)
                    && d.prefix() == 0
                {
                    state.underlay.push(d);
                }
            }
            // Pin each endpoint to its current path before the /1s capture it.
            for &ep in &plan.endpoints {
                if state.needs_pin(ep) && !state.pinned.contains_key(&ep) {
                    state.pin(&mut rm, ep, false);
                }
            }
        }

        let mut wanted: Vec<Route> = Vec::new();
        if plan.default_v4 {
            wanted.push(on_tunnel(Ipv4Addr::new(0, 0, 0, 0).into(), 1));
            wanted.push(on_tunnel(Ipv4Addr::new(128, 0, 0, 0).into(), 1));
        }
        if plan.default_v6 {
            wanted.push(on_tunnel(Ipv6Addr::UNSPECIFIED.into(), 1));
            wanted.push(on_tunnel(
                Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0).into(),
                1,
            ));
        }
        wanted.extend(
            plan.routes
                .iter()
                .map(|n| on_tunnel(n.network(), n.prefix_len())),
        );

        for route in wanted {
            match rm.add(&route) {
                Ok(()) => {
                    tracing::info!(dst = %route.destination(), prefix = route.prefix(), "route added");
                    state.routes.push(route);
                }
                Err(e) => {
                    tracing::warn!(dst = %route.destination(), prefix = route.prefix(), %e, "couldn't add route")
                }
            }
        }
        Ok(Installed { macos: state })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn host_route_embeds_kame_scope_for_link_local_v6_gateway() {
            let ep: IpAddr = "2001:db8::1".parse().unwrap();
            let gw: IpAddr = "fe80::86a3:29ff:fe46:9eb3".parse().unwrap();
            let via = Route::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                .with_gateway(gw)
                .with_if_index(14);
            let pinned = host_route(ep, &via).expect("builds scoped host route");
            assert_eq!(pinned.destination(), ep);
            assert_eq!(pinned.prefix(), 128);
            assert_eq!(
                pinned.gateway(),
                Some("fe80:e::86a3:29ff:fe46:9eb3".parse().unwrap())
            );
            assert!(!pinned.if_scope());

            // Global IPv6 gateways must not be modified.
            let global_gw: IpAddr = "2001:db8::ffff".parse().unwrap();
            let via_global = Route::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                .with_gateway(global_gw)
                .with_if_index(14);
            assert_eq!(
                host_route(ep, &via_global).unwrap().gateway(),
                Some(global_gw)
            );

            // Link-local gateway with no interface cannot be scoped.
            let unscoped = Route::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).with_gateway(gw);
            assert!(host_route(ep, &unscoped).is_none());

            // IPv4 gateways pass through unchanged.
            let ep4: IpAddr = "198.51.100.1".parse().unwrap();
            let gw4: IpAddr = "192.0.2.1".parse().unwrap();
            let via4 = Route::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                .with_gateway(gw4)
                .with_if_index(14);
            let pinned4 = host_route(ep4, &via4).unwrap();
            assert_eq!(pinned4.prefix(), 32);
            assert_eq!(pinned4.gateway(), Some(gw4));
        }

        #[test]
        fn pick_global_route_skips_ifscope_routes() {
            let scoped_specific = Route::new("2001:db8::".parse().unwrap(), 64)
                .with_gateway("fe80::1".parse().unwrap())
                .with_if_index(5)
                .with_if_scope(true);
            let scoped_default = Route::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                .with_gateway("fe80::".parse().unwrap())
                .with_if_index(5)
                .with_if_scope(true);
            let global_default = Route::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                .with_gateway("fe80::86a3:29ff:fe46:9eb3".parse().unwrap())
                .with_if_index(14);

            let ep: IpAddr = "2001:db8::42".parse().unwrap();
            let picked =
                pick_global_route(vec![scoped_specific, scoped_default, global_default], &ep)
                    .expect("finds global default");
            assert_eq!(picked.if_index(), Some(14));
            assert!(!picked.if_scope());
        }

        /// Verifies adding and deleting an IPv6 host route through a real
        /// link-local default gateway on macOS. Needs root and IPv6:
        /// `sudo cargo test -p vpnd pins_ipv6_host_route_via_link_local_gateway -- --ignored`
        #[test]
        #[ignore]
        fn pins_ipv6_host_route_via_link_local_gateway() {
            let mut rm = RouteManager::new().unwrap();
            let via = find_global_route(&mut rm, &IpAddr::V6(Ipv6Addr::UNSPECIFIED))
                .unwrap()
                .expect("an IPv6 global default route");
            let Some(IpAddr::V6(gw)) = via.gateway() else {
                panic!("expected IPv6 gateway, got {via}");
            };
            assert!(
                gw.is_unicast_link_local(),
                "expected link-local IPv6 gateway, got {gw}"
            );

            let probe: IpAddr = "2001:db8::72".parse().unwrap();
            let route = host_route(probe, &via).expect("builds scoped host route");
            rm.add(&route).expect("adding scoped IPv6 host route");
            struct Guard(Route);
            impl Drop for Guard {
                fn drop(&mut self) {
                    if let Ok(mut rm) = RouteManager::new() {
                        let _ = rm.delete(&self.0);
                    }
                }
            }
            let guard = Guard(route);

            let found = find_global_route(&mut rm, &probe)
                .unwrap()
                .expect("pinned host route present");
            assert_eq!(found.destination(), probe);
            assert_eq!(found.prefix(), 128);
            assert_eq!(found.gateway(), Some(IpAddr::V6(gw)));
            assert_eq!(found.if_index(), via.if_index());

            let route = guard.0.clone();
            std::mem::forget(guard);
            rm.delete(&route).expect("deleting scoped IPv6 host route");
            let after = find_global_route(&mut rm, &probe).unwrap();
            assert!(after.is_none_or(|r| r.prefix() != 128));
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use anyhow::{Context, Result};
    use futures_util::TryStreamExt;
    use ipnet::IpNet;
    use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};
    use rtnetlink::{Handle, IpVersion, RouteMessageBuilder};

    use super::{FWMARK, Plan, TABLE};

    // Just ahead of the main table's rule at 32766.
    const SUPPRESS_PRIORITY: u32 = 32_760;
    const NOT_MARKED_PRIORITY: u32 = 32_761;

    pub async fn apply(plan: &Plan, ifname: &str) -> Result<super::Installed> {
        let (conn, handle, _) = rtnetlink::new_connection().context("opening netlink")?;
        tokio::spawn(conn);
        let index = handle
            .link()
            .get()
            .match_name(ifname.to_owned())
            .execute()
            .try_next()
            .await?
            .with_context(|| format!("no interface {ifname}"))?
            .header
            .index;

        if plan.default_v4 {
            remove_our_rules(&handle, IpVersion::V4).await?;
        }
        if plan.default_v6 {
            remove_our_rules(&handle, IpVersion::V6).await?;
        }
        for net in &plan.routes {
            let msg = match net {
                IpNet::V4(n) => RouteMessageBuilder::<Ipv4Addr>::new()
                    .destination_prefix(n.network(), n.prefix_len())
                    .output_interface(index)
                    .build(),
                IpNet::V6(n) => RouteMessageBuilder::<Ipv6Addr>::new()
                    .destination_prefix(n.network(), n.prefix_len())
                    .output_interface(index)
                    .build(),
            };
            match handle.route().add(msg).execute().await {
                Ok(()) => tracing::info!(%net, dev = ifname, "route added"),
                // Someone else's route for the same prefix wins; say so.
                Err(e) => tracing::warn!(%net, %e, "couldn't add route"),
            }
        }
        if plan.default_v4 {
            let route = RouteMessageBuilder::<Ipv4Addr>::new()
                .output_interface(index)
                .table_id(TABLE)
                .build();
            handle
                .route()
                .add(route)
                .execute()
                .await
                .context("adding IPv4 tunnel default route")?;
            let r = handle.rule().add().v4();
            add_rules(r.table_id(TABLE).fw_mark(FWMARK), handle.rule().add().v4()).await?;
            tracing::info!(dev = ifname, "all IPv4 traffic now goes through the tunnel");
        }
        if plan.default_v6 {
            let route = RouteMessageBuilder::<Ipv6Addr>::new()
                .output_interface(index)
                .table_id(TABLE)
                .build();
            handle
                .route()
                .add(route)
                .execute()
                .await
                .context("adding IPv6 tunnel default route")?;
            let r = handle.rule().add().v6();
            add_rules(r.table_id(TABLE).fw_mark(FWMARK), handle.rule().add().v6()).await?;
            tracing::info!(dev = ifname, "all IPv6 traffic now goes through the tunnel");
        }
        Ok(super::Installed::default())
    }

    async fn add_rules<T>(
        mut not_marked: rtnetlink::RuleAddRequest<T>,
        suppress: rtnetlink::RuleAddRequest<T>,
    ) -> Result<()> {
        not_marked.message_mut().header.flags |= RuleFlags::Invert;
        // The builder defaults to action "none", which makes the kernel fail
        // every lookup that reaches the rule with EINVAL.
        not_marked
            .action(RuleAction::ToTable)
            .priority(NOT_MARKED_PRIORITY)
            .execute()
            .await
            .context("adding fwmark rule")?;
        let mut suppress = suppress.table_id(u32::from(
            rtnetlink::packet_route::route::RouteHeader::RT_TABLE_MAIN,
        ));
        suppress
            .message_mut()
            .attributes
            .push(RuleAttribute::SuppressPrefixLen(0));
        suppress
            .action(RuleAction::ToTable)
            .priority(SUPPRESS_PRIORITY)
            .execute()
            .await
            .context("adding suppress_prefixlength rule")?;
        Ok(())
    }

    fn is_ours(rule: &RuleMessage) -> bool {
        rule.attributes.iter().any(|a| match a {
            RuleAttribute::FwMark(m) => *m == FWMARK,
            RuleAttribute::Table(t) => *t == TABLE,
            RuleAttribute::Priority(p) => *p == SUPPRESS_PRIORITY,
            _ => false,
        })
    }

    async fn remove_our_rules(handle: &Handle, v: IpVersion) -> Result<()> {
        let rules: Vec<RuleMessage> = handle.rule().get(v).execute().try_collect().await?;
        for rule in rules.into_iter().filter(is_ours) {
            handle
                .rule()
                .del(rule)
                .execute()
                .await
                .context("removing stale rule")?;
            tracing::debug!("removed a policy rule left by an earlier run");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(addresses: &[&str], peers: &[&[&str]]) -> Config {
        let key = vpn_proto::keys::KeyPair::generate().unwrap();
        let mut text = format!(
            "[interface]\nprivate_key = \"{}\"\naddresses = [{}]\n",
            key.private.to_base64(),
            addresses
                .iter()
                .map(|a| format!("\"{a}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for ips in peers {
            let pk = vpn_proto::keys::KeyPair::generate().unwrap().public;
            text += &format!(
                "[[peer]]\npublic_key = \"{}\"\nallowed_ips = [{}]\n",
                pk.to_base64(),
                ips.iter()
                    .map(|a| format!("\"{a}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Config::parse(&text).unwrap()
    }

    #[test]
    fn skips_what_the_interface_subnet_covers() {
        let c = config(
            &["10.8.0.2/24"],
            &[&["10.8.0.0/24", "10.8.0.1/32", "192.168.50.0/24"]],
        );
        let p = plan(&c);
        assert_eq!(p.routes, vec!["192.168.50.0/24".parse::<IpNet>().unwrap()]);
        assert!(!p.has_default());
    }

    #[test]
    fn default_routes_switch_on_policy_routing() {
        let c = config(
            &["10.8.0.2/24", "fd08::2/64"],
            &[&["0.0.0.0/0", "::/0"], &["172.16.0.0/12"]],
        );
        let p = plan(&c);
        assert!(p.default_v4 && p.default_v6 && p.has_default());
        assert_eq!(p.routes, vec!["172.16.0.0/12".parse::<IpNet>().unwrap()]);
    }
}
