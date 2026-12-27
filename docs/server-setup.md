# Running an exit node

This takes a fresh Linux server with a public IP and turns it into a VPN
server whose clients can reach the internet through it. Every step here is
also run by `tests/netns.sh` in CI, using the same nftables file.

## 1. Install and configure vpnd

```sh
cargo build --release -p vpnd
sudo install target/release/vpnd /usr/local/bin/

vpnd init -o server.toml --address 10.8.0.1/24 --listen-port 51820
vpnd peer add -c server.toml --name laptop --endpoint <SERVER_HOST>:51820 \
  --full-tunnel --psk --out laptop.toml
vpnd check -c server.toml
```

`vpnd init` writes a `0600` config with a fresh keypair; `vpnd peer add` picks
the next free address in the subnet, appends the peer atomically, and with
`--psk` writes a shared 32-byte pre-shared key into both configs. You can also
hand-edit `/etc/vpnd/server.toml` starting from `examples/server.toml` (with
`vpnd keygen` / `vpnd pskgen`) and `chmod 600` it.

Open UDP 51820 (or whichever `listen_port` you chose) in any cloud firewall
or security group in front of the server.

### Run it as a service

```sh
sudo mv server.toml /etc/vpnd/vpn0.toml   # root:root, mode 600
sudo install -D -m 644 packaging/sysusers.d/vpnd.conf /etc/sysusers.d/vpnd.conf
sudo systemd-sysusers
sudo install -m 644 packaging/systemd/vpnd@.service /etc/systemd/system/
sudo systemctl enable --now vpnd@vpn0
journalctl -u vpnd@vpn0 -f
```

The instance name is both the config file's name and the interface name.
vpnd starts as root with only the capabilities setup needs. systemd hands
it a private copy of the config through `LoadCredential`, so the file can
stay readable only by root. Once the tunnel, routes and DNS are in place,
vpnd switches to the `vpnd` user and drops every capability.

Or with Docker:

```sh
docker build -t vpnd .
docker run -d --cap-add NET_ADMIN --device /dev/net/tun -p 51820:51820/udp \
  -v /etc/vpnd/vpn0.toml:/etc/vpnd/vpnd.toml:ro vpnd
```

### Adding and removing clients

Use `vpnd peer add` / `vpnd peer rm` with `--reload` (or edit the file and run
`systemctl reload`):

```sh
sudo vpnd peer add -c /etc/vpnd/vpn0.toml --name phone \
  --endpoint <SERVER_HOST>:51820 --psk --out phone.toml --reload -i vpn0
sudo vpnd peer rm -c /etc/vpnd/vpn0.toml phone --reload -i vpn0
sudo vpnd reload --dry-run -c /etc/vpnd/vpn0.toml -i vpn0
sudo systemctl reload vpnd@vpn0      # or: sudo vpnd reload -c /etc/vpnd/vpn0.toml -i vpn0
docker exec <container> vpnd reload -c /etc/vpnd/vpnd.toml -i tun0
```

Peers are matched by public key. New ones are added, missing ones are
dropped along with their sessions, and the rest keep their sessions while
taking any new `allowed_ips` or `persistent_keepalive`. Nobody else's
traffic stalls. `vpnd reload` reads the file as root and sends it to the
daemon over `/run/vpnd/<interface>.sock`, which only root can open. A
re-read on SIGHUP couldn't work: systemd's private copy of the config
isn't refreshed on reload, and the daemon can no longer read
`/etc/vpnd`.

`[interface]` settings, and `allowed_ips` outside the interface's subnet
(which need an OS route), still need a restart. Reload says so when it
sees them, and refuses a different `private_key` outright.

### Checking status

The same control socket answers live status queries without needing the
Prometheus endpoint enabled:

```sh
sudo vpnd show                       # every running tunnel in /run/vpnd
sudo vpnd show --watch               # live refresh with RX/TX throughput rates
sudo vpnd show -i vpn0               # one tunnel
sudo vpnd show -i vpn0 --json        # structured JSON for scripting
```

Each peer entry shows its last seen endpoint, `allowed_ips`, session state,
time since the last handshake, and wire-level transfer counts.

## 2. Turn on forwarding

By default Linux only delivers packets addressed to itself and drops the
rest. A VPN server has to pass packets from `tun0` out of `eth0` and back,
which is forwarding:

```sh
sudo tee /etc/sysctl.d/99-vpnd.conf <<'CONF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
CONF
sudo sysctl --system
```

## 3. NAT the tunnel subnet

Set `WAN` in [`examples/nftables-exit.conf`](../examples/nftables-exit.conf)
to the interface that holds the public IP (`ip route get 1.1.1.1` shows it),
then:

```sh
sudo nft -f examples/nftables-exit.conf
```

To keep it across reboots, put the file in `/etc/nftables.d/` or include it
from `/etc/nftables.conf`, and enable the `nftables` service. If your host
firewall's forward chain defaults to `drop`, also accept traffic between
`tun0` and `WAN` there.

IPv6 works the same way if you give the tunnel an IPv6 subnet. Either
masquerade it (NAT66, the same rule with `ip6 saddr`), or route a real
prefix from your provider to the server and skip NAT entirely.

## 4. Point a client's traffic at the tunnel

On the client, set `allowed_ips = ["0.0.0.0/0"]` (add `"::/0"` for IPv6
too). On Linux, `vpnd up` then sets up routing itself, the same way wg-quick
does:

```
$ ip rule
32760:  from all lookup main suppress_prefixlength 0
32761:  not from all fwmark 0x7670 lookup 30320
$ ip route show table 30320
default dev tun0
```

vpnd marks its own UDP socket with 0x7670. Unmarked traffic, which is
everything except vpnd's packets to the server, skips the main table's
default route (`suppress_prefixlength 0`) and lands in table 30320, which
sends it into the tunnel. vpnd's marked packets take the normal default
route, so the tunnel never tries to carry its own transport. This keeps
working when the server's address changes, unlike a fixed host route.
LAN routes in the main table still win, because only the default route is
suppressed.

On exit the kernel removes the routes along with the TUN device. The two
rules stay behind, because vpnd no longer has the privilege to delete them,
but with table 30320 empty they just fall through. The next `vpnd up`
removes them.

`curl https://ifconfig.me` from the client should now print the server's IP.

## What happens to one packet

A client at 10.8.0.2 opens a connection to 93.184.215.14:

1. The client's kernel looks up 93.184.215.14. The packet isn't marked, so it
   gets table 30320's `default dev tun0`,
   and hands the packet to vpnd through the TUN device.
2. vpnd's routing table (`allowed_ips`) maps it to the server, so vpnd
   encrypts it and sends a UDP datagram from the client's real address to the
   server's port 51820. The outer packet carries vpnd's mark, so it takes the
   normal default route instead of the tunnel.
3. The server's vpnd authenticates and decrypts it, checks that the inner
   source 10.8.0.2 routes back to the peer that sent it, and writes the inner
   packet to `tun0`.
4. The server's kernel sees a packet for 93.184.215.14 arrive on `tun0`.
   Forwarding is on, so it routes it out of `eth0`.
5. On the way out, the `postrouting` hook masquerades the source from
   10.8.0.2 to the server's public IP, and conntrack records the mapping.
6. The reply comes back to the server's public IP. conntrack recognizes it,
   rewrites the destination back to 10.8.0.2, and the kernel routes it to
   `tun0` because of the `10.8.0.0/24` route that `vpnd up` installed.
7. The server's vpnd looks up 10.8.0.2, picks that client's session,
   encrypts, and sends it to the client's last known endpoint. The client
   decrypts it and writes it to its own `tun0`.

`conntrack -L` on the server shows the mappings from step 5 while traffic flows.
