# Running vpnd on macOS

This sets up `vpnd` as a background client daemon on Apple silicon using
`launchd`. For the server side, see [server-setup.md](server-setup.md).

## 1. Install the binary

Download `vpnd-*-aarch64-apple-darwin.tar.gz` from the
[releases page](https://github.com/JackFurton/vpn/releases), extract it, and
clear the quarantine attribute (the binary isn't notarized):

```sh
xattr -d com.apple.quarantine vpnd
sudo install -m 755 vpnd /usr/local/bin/vpnd
```

Or build from source:

```sh
cargo build --release -p vpnd
sudo install -m 755 target/release/vpnd /usr/local/bin/vpnd
```

## 2. Install the config

Put your client config (for example one generated on the server with
`vpnd peer add --out client.toml`) at `/etc/vpnd/client.toml` owned by root
with mode `600`:

```sh
sudo install -d -m 700 /etc/vpnd
sudo install -m 600 client.toml /etc/vpnd/client.toml
sudo vpnd check -c /etc/vpnd/client.toml
```

On macOS, `vpnd` picks the next free `utun` interface automatically unless you
pass `-i utunN` in `ProgramArguments`. If `allowed_ips` includes `0.0.0.0/0`,
`vpnd` installs split default routes (`0.0.0.0/1` and `128.0.0.0/1`) plus host
routes for each peer endpoint so tunnel packets don't loop back in. If `dns` is
set, it registers a resolver entry with `scutil` and removes it on exit.

> **Known limitation:** endpoint host routes through a link-local IPv6 gateway
> (`fe80::...`) aren't supported yet — see issue
> [#72](https://github.com/JackFurton/vpn/issues/72).

## 3. Run it with launchd

Install [`packaging/launchd/com.jackfurton.vpnd.plist`](../packaging/launchd/com.jackfurton.vpnd.plist):

```sh
sudo install -m 644 packaging/launchd/com.jackfurton.vpnd.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.jackfurton.vpnd.plist
```

Check status and logs:

```sh
sudo vpnd show
tail -f /var/log/vpnd.log
```

## 4. Reload, stop, and uninstall

Reload peer changes without restarting the tunnel:

```sh
sudo vpnd reload -c /etc/vpnd/client.toml -i utun3
```

(Check `sudo vpnd show` for the assigned `utun` name, or pass a fixed
`--control /var/run/vpnd/client.sock` in the plist.)

Stop and remove the daemon:

```sh
sudo launchctl bootout system /Library/LaunchDaemons/com.jackfurton.vpnd.plist
sudo rm /Library/LaunchDaemons/com.jackfurton.vpnd.plist
```
