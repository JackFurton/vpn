//! Moves bytes between the TUN device, the UDP socket and `Device`. All
//! protocol decisions live in `Device`; this only does IO.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tokio::time::MissedTickBehavior;
use vpn_proto::device::{Dest, Device, Outbox, PeerChanges, PeerConfig, Stats};
use vpn_proto::session::Session;

use crate::tun::{Tun, TunRx, TunTx};
use crate::udp::{Udp, UdpRx};

/// Retries are on a 5s scale; 250ms keeps them within a tick of on time.
const TICK: Duration = Duration::from_millis(250);
/// Rendering is cheap, but a scrape never needs fresher numbers than this.
const METRICS_EVERY: Duration = Duration::from_secs(1);

/// Packet IO the loop needs from a TUN device. A trait so tests can use
/// channels instead of a real interface, which needs root.
pub trait PacketDevice {
    fn recv_batch(&self, rx: &mut TunRx) -> impl Future<Output = io::Result<()>> + Send;
    fn send_batch(&self, tx: &mut TunTx) -> impl Future<Output = io::Result<()>> + Send;
}

impl PacketDevice for Tun {
    fn recv_batch(&self, rx: &mut TunRx) -> impl Future<Output = io::Result<()>> + Send {
        Tun::recv_batch(self, rx)
    }

    fn send_batch(&self, tx: &mut TunTx) -> impl Future<Output = io::Result<()>> + Send {
        Tun::send_batch(self, tx)
    }
}

/// With nothing else in flight, a batch with less crypto than this runs it
/// inline, so a lone ping doesn't pay for two thread wakeups. Tests use the
/// workers for any crypto at all.
const INLINE_BYTES: usize = if cfg!(test) { 1 } else { 8 * 1024 };

/// Requests to a running device, from the control socket.
pub enum Command {
    SetPeers {
        peers: Vec<PeerConfig>,
        hostnames: crate::resolve::HostnameMap,
        reply: oneshot::Sender<PeerChanges>,
    },
    Stats(oneshot::Sender<Stats>),
}

/// Runs until `shutdown` resolves or the TUN device fails. `on_endpoints`
/// gets every peer endpoint whenever one moves. `threads` counts this one,
/// so with more than one, the rest encrypt and decrypt while this one keeps
/// moving packets.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    mut device: Device,
    tun: &impl PacketDevice,
    udp: &Udp,
    mtu: usize,
    threads: usize,
    metrics: Option<crate::metrics::Publisher>,
    mut resolver: crate::resolve::HostResolver,
    mut commands: mpsc::Receiver<Command>,
    mut on_endpoints: impl FnMut(Vec<IpAddr>),
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let mut last_publish: Option<Instant> = None;
    let mut tun_rx = TunRx::new(mtu);
    let mut tun_tx = TunTx::default();
    let mut udp_rx = UdpRx::default();
    let max_segments = udp.max_segments(Session::encrypted_len(mtu, mtu));
    let mut pipeline = Pipeline::new(threads)?;
    let mut tick_out = Outbox::new();
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tokio::pin!(shutdown);

    loop {
        // Every branch is cancel-safe: losing the race drops a future that
        // hasn't consumed anything yet.
        tokio::select! {
            r = tun.recv_batch(&mut tun_rx), if pipeline.has_room() => {
                r?;
                let mut out = pipeline.outbox();
                device.prepare_tun(tun_rx.packets(), Instant::now(), &mut out);
                pipeline.submit(out);
            }
            r = udp.recv_batch(&mut udp_rx), if pipeline.has_room() => match r {
                Ok(()) => {
                    let mut out = pipeline.outbox();
                    device.prepare_udp(udp_rx.datagrams(), Instant::now(), &mut out);
                    pipeline.submit(out);
                }
                // Some platforms surface ICMP errors from earlier sends here.
                // They say nothing about this socket's health.
                Err(e) => tracing::debug!(%e, "UDP receive error"),
            },
            Some((seq, out)) = pipeline.done.recv() => pipeline.crypto_done(seq, out),
            Some(command) = commands.recv() => match command {
                Command::SetPeers { peers, hostnames, reply } => {
                    resolver.set_hostnames(hostnames);
                    let _ = reply.send(device.set_peers(peers));
                    if device.take_endpoints_changed() {
                        on_endpoints(device.endpoints().map(|e| e.ip()).collect());
                    }
                }
                Command::Stats(reply) => {
                    let _ = reply.send(device.stats(Instant::now()));
                }
            },
            (key, host, port, res) = resolver.recv() => {
                if let Some((key, addr)) = resolver.finish(key, &host, port, res)
                    && device.set_peer_endpoint(&key, addr)
                {
                    tracing::info!(
                        peer = %key.to_base64(),
                        host,
                        port,
                        endpoint = %addr,
                        "re-resolved peer endpoint"
                    );
                    if device.take_endpoints_changed() {
                        on_endpoints(device.endpoints().map(|e| e.ip()).collect());
                    }
                }
            }
            _ = ticker.tick() => {
                let now = Instant::now();
                device.tick(now, &mut tick_out);
                resolver.check_stalled(device.stalled_peers(now, crate::resolve::STALL_AFTER), now);
                if let Some(publisher) = &metrics
                    && last_publish.is_none_or(|t| now - t >= METRICS_EVERY)
                {
                    publisher.publish(&device.stats(now));
                    last_publish = Some(now);
                }
                send(&tick_out, tun, udp, max_segments, &mut tun_tx).await;
                tick_out.clear();
            }
            () = &mut shutdown => return Ok(()),
        }

        // Batches finish in the order they were read, whatever order their
        // crypto finished in.
        while let Some(mut out) = pipeline.next_ready() {
            device.finish(Instant::now(), &mut out);
            // Before sending: a reply to a peer's new address needs its
            // route in place (macOS full tunnel), or it loops into the tunnel.
            if device.take_endpoints_changed() {
                on_endpoints(device.endpoints().map(|e| e.ip()).collect());
            }
            send(&out, tun, udp, max_segments, &mut tun_tx).await;
            pipeline.recycle(out);
        }
    }
}

async fn send(
    out: &Outbox,
    tun: &impl PacketDevice,
    udp: &Udp,
    max_segments: usize,
    tun_tx: &mut TunTx,
) {
    for (to, bytes, segment) in out.udp_runs(max_segments) {
        if let Err(e) = udp.send_run(bytes, segment, to).await {
            tracing::debug!(%to, %e, "UDP send failed");
        }
    }
    for (dest, bytes) in out.iter() {
        if dest == Dest::Tun {
            tun_tx.push(bytes);
        }
    }
    if !tun_tx.is_empty()
        && let Err(e) = tun.send_batch(tun_tx).await
    {
        tracing::warn!(%e, "TUN write failed");
    }
}

/// Batches between being read and being finished, numbered in read order.
struct Pipeline {
    workers: Option<rayon_core::ThreadPool>,
    max_in_flight: usize,
    done_tx: mpsc::UnboundedSender<(u64, Outbox)>,
    done: mpsc::UnboundedReceiver<(u64, Outbox)>,
    next_seq: u64,
    next_finish: u64,
    /// Crypto finished, waiting for every batch before them.
    ready: BTreeMap<u64, Outbox>,
    spare: Vec<Outbox>,
}

impl Pipeline {
    fn new(threads: usize) -> io::Result<Self> {
        let workers = (threads > 1)
            .then(|| {
                rayon_core::ThreadPoolBuilder::new()
                    .num_threads(threads - 1)
                    .thread_name(|i| format!("vpnd-crypto-{i}"))
                    .build()
                    .map_err(io::Error::other)
            })
            .transpose()?;
        let (done_tx, done) = mpsc::unbounded_channel();
        Ok(Self {
            // Enough that every worker has the next batch queued.
            max_in_flight: 2 * threads.max(1),
            workers,
            done_tx,
            done,
            next_seq: 0,
            next_finish: 0,
            ready: BTreeMap::new(),
            spare: Vec::new(),
        })
    }

    fn in_flight(&self) -> usize {
        (self.next_seq - self.next_finish) as usize
    }

    fn has_room(&self) -> bool {
        self.in_flight() < self.max_in_flight
    }

    fn outbox(&mut self) -> Outbox {
        self.spare.pop().unwrap_or_default()
    }

    fn submit(&mut self, mut out: Outbox) {
        let seq = self.next_seq;
        self.next_seq += 1;
        match &self.workers {
            // Raising the bar (offload only 16 KB and up) cut Linux from 10.3
            // to 7.7 Gbit/s: plenty of batches under load are smaller.
            Some(pool) if self.in_flight() > 1 || out.crypto_bytes() >= INLINE_BYTES => {
                let done = self.done_tx.clone();
                pool.spawn(move || {
                    out.run_crypto();
                    // Fails only once the loop has exited.
                    let _ = done.send((seq, out));
                });
            }
            _ => {
                out.run_crypto();
                self.ready.insert(seq, out);
            }
        }
    }

    fn crypto_done(&mut self, seq: u64, out: Outbox) {
        self.ready.insert(seq, out);
    }

    fn next_ready(&mut self) -> Option<Outbox> {
        let out = self.ready.remove(&self.next_finish)?;
        self.next_finish += 1;
        Some(out)
    }

    fn recycle(&mut self, mut out: Outbox) {
        out.clear();
        self.spare.push(out);
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::sync::{Mutex, mpsc, oneshot};
    use vpn_proto::device::PeerConfig;
    use vpn_proto::keys::KeyPair;

    use super::*;

    struct ChannelTun {
        from_kernel: Mutex<mpsc::Receiver<Vec<u8>>>,
        to_kernel: mpsc::Sender<Vec<u8>>,
    }

    impl PacketDevice for ChannelTun {
        async fn recv_batch(&self, rx: &mut TunRx) -> io::Result<()> {
            let p = self.from_kernel.lock().await.recv().await;
            let p = p.ok_or_else(|| io::Error::other("closed"))?;
            rx.set(&p);
            Ok(())
        }

        async fn send_batch(&self, tx: &mut TunTx) -> io::Result<()> {
            for packet in tx.packets() {
                self.to_kernel
                    .send(packet.to_vec())
                    .await
                    .map_err(|_| io::Error::other("closed"))?;
            }
            tx.clear();
            Ok(())
        }
    }

    /// One side of the tunnel: inject packets as the kernel would, and read
    /// what the loop writes back.
    struct Side {
        inject: mpsc::Sender<Vec<u8>>,
        delivered: mpsc::Receiver<Vec<u8>>,
        stop: oneshot::Sender<()>,
        commands: mpsc::Sender<Command>,
        task: tokio::task::JoinHandle<io::Result<()>>,
    }

    fn spawn(device: Device, udp: Udp, threads: usize) -> Side {
        let (inject, from_kernel) = mpsc::channel(16);
        let (to_kernel, delivered) = mpsc::channel(16);
        let (stop, stopped) = oneshot::channel();
        let (commands, command_rx) = mpsc::channel(1);
        let task = tokio::spawn(async move {
            let tun = ChannelTun {
                from_kernel: Mutex::new(from_kernel),
                to_kernel,
            };
            run(
                device,
                &tun,
                &udp,
                1420,
                threads,
                None,
                crate::resolve::HostResolver::new(
                    std::collections::HashMap::new(),
                    crate::resolve::system_lookup(),
                ),
                command_rx,
                |_| {},
                async {
                    let _ = stopped.await;
                },
            )
            .await
        });
        Side {
            inject,
            delivered,
            stop,
            commands,
            task,
        }
    }

    fn ipv4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&48u16.to_be_bytes());
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..].fill(0xab);
        p
    }

    async fn next(side: &mut Side) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), side.delivered.recv())
            .await
            .expect("packet should arrive within 5s")
            .expect("loop still running")
    }

    /// A knows B's endpoint; B learns A's from the handshake.
    fn pair(threads: usize) -> (Side, Side) {
        let (ka, kb) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let udp_a = Udp::bind(0, None).unwrap();
        let udp_b = Udp::bind(0, None).unwrap();
        let b_port = udp_b.local_addr().unwrap().port();

        let mut a = Device::new(ka.private, 1420);
        a.add_peer(PeerConfig {
            public_key: kb.public,
            preshared_key: None,
            endpoint: Some(SocketAddr::from(([127, 0, 0, 1], b_port))),
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
            persistent_keepalive: None,
            expires_at: None,
        });
        let mut b = Device::new(kb.private, 1420);
        b.add_peer(PeerConfig {
            public_key: ka.public,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.0.0.1/32".parse().unwrap()],
            persistent_keepalive: None,
            expires_at: None,
        });

        (spawn(a, udp_a, threads), spawn(b, udp_b, threads))
    }

    async fn stop(sides: [Side; 2]) {
        for side in sides {
            side.stop.send(()).unwrap();
            side.task.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn forwards_both_directions_over_real_udp() {
        for threads in [1, 3] {
            let (mut a, mut b) = pair(threads);
            let ping = ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
            a.inject.send(ping.clone()).await.unwrap();
            assert_eq!(next(&mut b).await, ping);

            let pong = ipv4([10, 0, 0, 2], [10, 0, 0, 1]);
            b.inject.send(pong.clone()).await.unwrap();
            assert_eq!(next(&mut a).await, pong);
            stop([a, b]).await;
        }
    }

    #[tokio::test]
    async fn set_peers_reaches_the_running_device() {
        let (a, mut b) = pair(1);
        let ping = ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
        a.inject.send(ping.clone()).await.unwrap();
        assert_eq!(next(&mut b).await, ping);

        let (reply, changes) = oneshot::channel();
        b.commands
            .send(Command::SetPeers {
                peers: vec![],
                hostnames: std::collections::HashMap::new(),
                reply,
            })
            .await
            .unwrap();
        assert_eq!(changes.await.unwrap().removed, 1);
        a.inject.send(ping.clone()).await.unwrap();
        let late = tokio::time::timeout(Duration::from_millis(300), b.delivered.recv()).await;
        assert!(late.is_err(), "B no longer knows A");
        stop([a, b]).await;
    }

    #[tokio::test]
    async fn stats_command_returns_live_device_state() {
        let (a, mut b) = pair(1);
        let ping = ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
        a.inject.send(ping.clone()).await.unwrap();
        assert_eq!(next(&mut b).await, ping);

        let (reply, stats) = oneshot::channel();
        b.commands.send(Command::Stats(reply)).await.unwrap();
        let stats = stats.await.unwrap();
        assert_eq!(stats.peers.len(), 1);
        assert!(stats.peers[0].has_session);
        assert!(stats.peers[0].endpoint.is_some());
        assert!(stats.peers[0].since_handshake.is_some());
        assert_eq!(stats.peers[0].counters.rx_packets, 1);
        assert!(stats.peers[0].counters.rx_bytes > 0);
        stop([a, b]).await;
    }

    /// Workers finish batches in any order; the far side still gets every
    /// packet in the order it was sent.
    #[tokio::test]
    async fn worker_pipeline_keeps_order() {
        let (a, mut b) = pair(3);
        let first = ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
        a.inject.send(first.clone()).await.unwrap();
        assert_eq!(next(&mut b).await, first);

        let packets: Vec<_> = (0..500u16)
            .map(|i| {
                let mut p = ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
                p[20..22].copy_from_slice(&i.to_be_bytes());
                p
            })
            .collect();
        let inject = a.inject.clone();
        let sending = tokio::spawn({
            let packets = packets.clone();
            async move {
                for p in packets {
                    inject.send(p).await.unwrap();
                }
            }
        });
        for p in &packets {
            assert_eq!(&next(&mut b).await, p);
        }
        sending.await.unwrap();
        stop([a, b]).await;
    }

    #[tokio::test]
    async fn resolves_missing_hostname_endpoint_and_brings_tunnel_up() {
        let (ka, kb) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let udp_a = Udp::bind(0, None).unwrap();
        let udp_b = Udp::bind(0, None).unwrap();
        let b_port = udp_b.local_addr().unwrap().port();

        let mut a_dev = Device::new(ka.private, 1420);
        a_dev.add_peer(PeerConfig {
            public_key: kb.public.clone(),
            preshared_key: None,
            // Simulate a startup DNS failure: no endpoint yet, keepalive set.
            endpoint: None,
            allowed_ips: vec!["10.0.0.2/32".parse().unwrap()],
            persistent_keepalive: Some(Duration::from_secs(1)),
            expires_at: None,
        });
        let mut b_dev = Device::new(kb.private, 1420);
        b_dev.add_peer(PeerConfig {
            public_key: ka.public,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec!["10.0.0.1/32".parse().unwrap()],
            persistent_keepalive: None,
            expires_at: None,
        });

        let mut hostnames = std::collections::HashMap::new();
        hostnames.insert(kb.public, ("peer.example.test".into(), b_port));
        let lookup: crate::resolve::LookupFn = std::sync::Arc::new(move |_, port| {
            Box::pin(async move { Ok(SocketAddr::from(([127, 0, 0, 1], port))) })
        });
        let resolver =
            crate::resolve::HostResolver::with_cooldown(hostnames, lookup, Duration::from_secs(1));

        let (inject_a, from_a) = mpsc::channel(16);
        let (to_a, delivered_a) = mpsc::channel(16);
        let (stop_a, stopped_a) = oneshot::channel();
        let (commands_a, cmd_rx_a) = mpsc::channel(1);
        let task_a = tokio::spawn(async move {
            let tun = ChannelTun {
                from_kernel: Mutex::new(from_a),
                to_kernel: to_a,
            };
            run(
                a_dev,
                &tun,
                &udp_a,
                1420,
                1,
                None,
                resolver,
                cmd_rx_a,
                |_| {},
                async {
                    let _ = stopped_a.await;
                },
            )
            .await
        });
        let a = Side {
            inject: inject_a,
            delivered: delivered_a,
            stop: stop_a,
            commands: commands_a,
            task: task_a,
        };
        let mut b = spawn(b_dev, udp_b, 1);

        let ping = ipv4([10, 0, 0, 1], [10, 0, 0, 2]);
        // Wait briefly for the tick to resolve peer.example.test -> 127.0.0.1:b_port.
        tokio::time::sleep(Duration::from_millis(400)).await;
        a.inject.send(ping.clone()).await.unwrap();
        assert_eq!(next(&mut b).await, ping);
        stop([a, b]).await;
    }
}
