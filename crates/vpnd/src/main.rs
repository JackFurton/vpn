use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use ipnet::IpNet;
use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use vpn_proto::ip::IpHeader;

use vpn_proto::keys::{KeyPair, PresharedKey, PrivateKey, PublicKey};
use vpnd::config::{Config, DEFAULT_MTU, Endpoint};
use vpnd::daemon;
use vpnd::tun::Tun;

#[derive(Parser)]
#[command(version, about = "VPN daemon")]
struct Cli {
    /// Log as plain text or one JSON object per line
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new static keypair
    Keygen,
    /// Read a private key on stdin and print its public key
    Pubkey,
    /// Generate a random 32-byte pre-shared key (base64)
    Pskgen,
    /// Generate a new server config with mode 0600
    Init {
        /// Output config file path.
        #[arg(short, long)]
        output: PathBuf,
        /// Interface address with prefix, e.g. 10.8.0.1/24. Repeatable.
        #[arg(long = "address", required = true)]
        addresses: Vec<IpNet>,
        #[arg(long)]
        listen_port: Option<u16>,
        #[arg(long)]
        mtu: Option<u16>,
        /// DNS server to configure on the interface. Repeatable.
        #[arg(long = "dns")]
        dns: Vec<IpAddr>,
        /// Address to serve Prometheus metrics on, e.g. 127.0.0.1:9100.
        #[arg(long)]
        metrics: Option<SocketAddr>,
        /// Overwrite output file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Add or remove peers in a config file
    Peer {
        #[command(subcommand)]
        action: PeerCommand,
    },
    /// Bring the tunnel up and run until SIGINT or SIGTERM
    Up {
        #[arg(short, long)]
        config: PathBuf,
        /// Interface name. Defaults to the OS's choice (tun0, utun3, ...).
        #[arg(short, long)]
        interface: Option<String>,
        /// Switch to this user (name or uid) once the tunnel is up. Needs
        /// vpnd started as root. Linux only.
        #[arg(short, long)]
        user: Option<String>,
        /// Socket `vpnd reload` and `vpnd show` connect to. Defaults to
        /// /run/vpnd/INTERFACE.sock (/var/run on macOS).
        #[arg(long)]
        control: Option<PathBuf>,
    },
    /// Show live state of a running tunnel (or all running tunnels)
    Show {
        /// The running tunnel's interface. If omitted, shows all running
        /// tunnels found in /run/vpnd (/var/run/vpnd on macOS).
        #[arg(short, long, conflicts_with = "control")]
        interface: Option<String>,
        /// The running tunnel's control socket, if `up` was given one.
        #[arg(long)]
        control: Option<PathBuf>,
        /// Print JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
        /// Refresh continuously every SECS seconds (default 1) with live RX/TX rates.
        #[arg(long, num_args = 0..=1, default_missing_value = "1", value_name = "SECS")]
        watch: Option<u64>,
    },
    /// Validate a config file and print a short summary
    Check {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Apply a changed config's peers to a running tunnel without dropping
    /// sessions. Interface settings still need a restart.
    Reload {
        #[arg(short, long)]
        config: PathBuf,
        /// The running tunnel's interface.
        #[arg(short, long, required_unless_present = "control")]
        interface: Option<String>,
        /// The running tunnel's control socket, if `up` was given one.
        #[arg(long)]
        control: Option<PathBuf>,
        /// Report what would change without applying it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print shell completion scripts for bash, zsh, or fish
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Create a TUN device and log every packet the kernel routes into it
    #[command(hide = true)]
    TunDump {
        /// Interface address with prefix, e.g. 10.9.0.1/24. Repeatable.
        #[arg(long = "address", required = true)]
        addresses: Vec<IpNet>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = DEFAULT_MTU)]
        mtu: u16,
    },
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Add a peer to a server config (and optionally write a client config)
    Add {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(long)]
        name: Option<String>,
        /// Existing peer public key (if omitted, generates a new keypair).
        #[arg(long)]
        public_key: Option<PublicKey>,
        /// Server endpoint (ip:port or host:port) to write into client config.
        #[arg(long)]
        endpoint: Option<Endpoint>,
        /// Allowed IP/CIDR for this peer on the server. Repeatable.
        /// Defaults to the next free host address in the server's subnet.
        #[arg(long = "allowed-ip")]
        allowed_ips: Vec<IpNet>,
        /// DNS server to write into client config. Repeatable.
        #[arg(long = "dns")]
        dns: Vec<IpAddr>,
        /// Persistent keepalive seconds for client config (defaults to 25).
        #[arg(long)]
        keepalive: Option<u16>,
        /// Route all traffic (0.0.0.0/0, plus ::/0 if server has IPv6) in client config.
        #[arg(long)]
        full_tunnel: bool,
        /// Write a ready-to-use 0600 client config to this path.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Generate a random pre-shared key for this peer (written to both configs).
        #[arg(long)]
        psk: bool,
        /// Overwrite --out if it already exists.
        #[arg(long)]
        force: bool,
        /// Reload the running tunnel after updating the server config.
        #[arg(long)]
        reload: bool,
        /// Running tunnel interface for --reload.
        #[arg(short, long)]
        interface: Option<String>,
        /// Running tunnel control socket for --reload.
        #[arg(long)]
        control: Option<PathBuf>,
    },
    /// Remove a peer from a server config by name or public key
    Rm {
        #[arg(short, long)]
        config: PathBuf,
        /// Peer name or base64 public key.
        target: String,
        /// Reload the running tunnel after updating the server config.
        #[arg(long)]
        reload: bool,
        /// Running tunnel interface for --reload.
        #[arg(short, long)]
        interface: Option<String>,
        /// Running tunnel control socket for --reload.
        #[arg(long)]
        control: Option<PathBuf>,
    },
    /// Generate and apply a fresh pre-shared key for an existing peer
    RotatePsk {
        #[arg(short, long)]
        config: PathBuf,
        /// Peer name or base64 public key.
        target: String,
        /// Also update the server's preshared_key in this client config file.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Reload the running tunnel after updating the server config.
        #[arg(long)]
        reload: bool,
        /// Running tunnel interface for --reload.
        #[arg(short, long)]
        interface: Option<String>,
        /// Running tunnel control socket for --reload.
        #[arg(long)]
        control: Option<PathBuf>,
    },
    /// Print a client config as a single-line `vpnd1:` invite string
    Export {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Import a `vpnd1:` invite string (or `-` to read stdin) into a 0600 config file
    Import {
        /// Invite string starting with `vpnd1:`, or `-` to read from stdin.
        invite: String,
        #[arg(short, long)]
        output: PathBuf,
        /// Overwrite output file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Render a client config (or its compact `vpnd1:` invite) as a terminal QR code
    Qr {
        #[arg(short, long)]
        config: PathBuf,
        /// Encode the raw TOML config instead of the compact `vpnd1:` invite.
        #[arg(long)]
        raw: bool,
    },
}

// One thread: the event loop is the only busy task. On a multi-thread
// runtime a worker polls kqueue and wakes the loop's thread through a condvar
// for every batch, which cost macOS about a fifth of vpnd's CPU per packet.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let logs = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr);
    match cli.log_format {
        LogFormat::Text => logs.with_ansi(std::io::stderr().is_terminal()).init(),
        LogFormat::Json => logs.json().init(),
    }

    match cli.command {
        Command::Keygen => {
            let kp = KeyPair::generate()?;
            println!("private: {}", kp.private.to_base64());
            println!("public:  {}", kp.public.to_base64());
        }
        Command::Pubkey => {
            let mut line = zeroize::Zeroizing::new(String::new());
            std::io::stdin().read_line(&mut line)?;
            let private: PrivateKey = line.parse().context("parsing private key")?;
            println!("{}", private.public_key().to_base64());
        }
        Command::Pskgen => {
            let psk = PresharedKey::generate()?;
            println!("{}", psk.to_base64());
        }
        Command::Init {
            output,
            addresses,
            listen_port,
            mtu,
            dns,
            metrics,
            force,
        } => {
            let res = vpnd::manage::init(vpnd::manage::InitOptions {
                output: output.clone(),
                addresses,
                listen_port,
                mtu,
                dns,
                metrics,
                force,
            })?;
            println!("wrote {}", output.display());
            println!("public key: {}", res.public_key);
        }
        Command::Peer { action } => match action {
            PeerCommand::Add {
                config,
                name,
                public_key,
                endpoint,
                allowed_ips,
                dns,
                keepalive,
                full_tunnel,
                out,
                psk,
                force,
                reload,
                interface,
                control,
            } => {
                let control_path = reload_target(reload, interface.as_deref(), control)?;
                let res = vpnd::manage::peer_add(vpnd::manage::PeerAddOptions {
                    server_config: config,
                    name,
                    public_key,
                    endpoint,
                    allowed_ips,
                    dns,
                    keepalive,
                    full_tunnel,
                    out,
                    psk,
                    force,
                })?;
                match res.name {
                    Some(name) => println!("added peer {name} ({})", res.public_key),
                    None => println!("added peer {}", res.public_key),
                }
                let ips = res
                    .allowed_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("allowed ips: {ips}");
                if let Some(client_path) = res.client_config {
                    println!("wrote client config {}", client_path.display());
                } else {
                    if let Some(private_key) = res.private_key {
                        println!("private key: {}", private_key.to_base64());
                    }
                    if let Some(psk) = res.preshared_key {
                        println!("preshared key: {}", psk.to_base64());
                    }
                }
                if let Some(path) = control_path {
                    for note in vpnd::control::reload(&path, &res.updated_server_text).await? {
                        println!("{note}");
                    }
                }
            }
            PeerCommand::Rm {
                config,
                target,
                reload,
                interface,
                control,
            } => {
                let control_path = reload_target(reload, interface.as_deref(), control)?;
                let res = vpnd::manage::peer_rm(&config, &target)?;
                match res.name {
                    Some(name) => println!("removed peer {name} ({})", res.public_key),
                    None => println!("removed peer {}", res.public_key),
                }
                if let Some(path) = control_path {
                    for note in vpnd::control::reload(&path, &res.updated_server_text).await? {
                        println!("{note}");
                    }
                }
            }
            PeerCommand::RotatePsk {
                config,
                target,
                out,
                reload,
                interface,
                control,
            } => {
                let control_path = reload_target(reload, interface.as_deref(), control)?;
                let res = vpnd::manage::peer_rotate_psk(&config, &target, out.as_deref())?;
                match res.name {
                    Some(name) => println!("rotated psk for {name} ({})", res.public_key),
                    None => println!("rotated psk for {}", res.public_key),
                }
                if let Some(client_path) = res.updated_client {
                    println!("updated client config {}", client_path.display());
                } else {
                    println!("preshared key: {}", res.preshared_key.to_base64());
                }
                if let Some(path) = control_path {
                    for note in vpnd::control::reload(&path, &res.updated_server_text).await? {
                        println!("{note}");
                    }
                }
            }
            PeerCommand::Export { config } => {
                let invite = vpnd::manage::export_invite(&config)?;
                println!("{}", *invite);
            }
            PeerCommand::Import {
                invite,
                output,
                force,
            } => {
                let raw_invite = if invite == "-" {
                    let mut buf = zeroize::Zeroizing::new(String::new());
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
                    buf
                } else {
                    zeroize::Zeroizing::new(invite)
                };
                let cfg = vpnd::manage::import_invite(&raw_invite, &output, force)?;
                println!("wrote {}", output.display());
                print!("{}", cfg.format_summary());
            }
            PeerCommand::Qr { config, raw } => {
                let qr = vpnd::manage::render_qr(&config, raw)?;
                println!("{qr}");
            }
        },
        Command::Up {
            config,
            interface,
            user,
            control,
        } => {
            let config = Config::load(&config)?;
            daemon::up(
                config,
                interface.as_deref(),
                user.as_deref(),
                control.as_deref(),
                daemon::shutdown_signal(),
            )
            .await?;
        }
        Command::Show {
            interface,
            control,
            json,
            watch,
        } => {
            let target = control.or_else(|| interface.as_deref().map(vpnd::control::default_path));
            if let Some(secs) = watch {
                if secs == 0 {
                    anyhow::bail!("--watch interval must be at least 1 second");
                }
                watch_status(
                    target.as_deref(),
                    json,
                    std::time::Duration::from_secs(secs),
                )
                .await?;
            } else if let Some(path) = target {
                let status = vpnd::control::show(&path).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&status)?);
                } else {
                    print!("{}", vpnd::control::format_status(&status));
                }
            } else {
                let statuses = vpnd::control::show_all(&vpnd::control::default_dir()).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&statuses)?);
                } else {
                    for (i, status) in statuses.iter().enumerate() {
                        if i > 0 {
                            println!();
                        }
                        print!("{}", vpnd::control::format_status(status));
                    }
                }
            }
        }
        Command::Check { config } => {
            let config = Config::load(&config)?;
            print!("{}", config.format_summary());
        }
        Command::Reload {
            config,
            interface,
            control,
            dry_run,
        } => {
            let text = zeroize::Zeroizing::new(
                std::fs::read_to_string(&config)
                    .with_context(|| format!("reading {}", config.display()))?,
            );
            // Catch mistakes here, with the file name, rather than as a
            // refusal from the daemon.
            Config::parse(&text).with_context(|| format!("in {}", config.display()))?;
            let path = control.unwrap_or_else(|| {
                vpnd::control::default_path(interface.as_deref().expect("clap requires one"))
            });
            let notes = if dry_run {
                vpnd::control::reload_dry_run(&path, &text).await?
            } else {
                vpnd::control::reload(&path, &text).await?
            };
            for note in notes {
                println!("{note}");
            }
        }
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "vpnd", &mut std::io::stdout());
        }
        Command::TunDump {
            addresses,
            name,
            mtu,
        } => tun_dump(&addresses, name.as_deref(), mtu).await?,
    }
    Ok(())
}

fn reload_target(
    reload: bool,
    interface: Option<&str>,
    control: Option<PathBuf>,
) -> Result<Option<PathBuf>> {
    if !reload {
        return Ok(None);
    }
    match control.or_else(|| interface.map(vpnd::control::default_path)) {
        Some(path) => Ok(Some(path)),
        None => anyhow::bail!("--reload requires --interface or --control"),
    }
}

async fn watch_status(
    target: Option<&std::path::Path>,
    json: bool,
    interval: std::time::Duration,
) -> Result<()> {
    use std::collections::HashMap;
    use std::io::Write;
    use std::time::Instant;

    let mut prev: HashMap<String, (vpnd::control::Status, Instant)> = HashMap::new();
    let is_tty = std::io::stdout().is_terminal();
    loop {
        let now = Instant::now();
        let statuses = match target {
            Some(path) => vec![vpnd::control::show(path).await?],
            None => vpnd::control::show_all(&vpnd::control::default_dir()).await?,
        };
        if json {
            if target.is_some() {
                println!("{}", serde_json::to_string(&statuses[0])?);
            } else {
                println!("{}", serde_json::to_string(&statuses)?);
            }
        } else {
            if is_tty {
                print!("\x1b[2J\x1b[H");
            }
            for (i, status) in statuses.iter().enumerate() {
                if i > 0 {
                    println!();
                }
                let rates = prev
                    .get(&status.interface)
                    .map(|(old, at)| vpnd::control::compute_rates(old, status, now - *at));
                print!(
                    "{}",
                    vpnd::control::format_status_with_rates(status, rates.as_ref())
                );
            }
            let _ = std::io::stdout().flush();
        }
        prev = statuses
            .into_iter()
            .map(|s| (s.interface.clone(), (s, now)))
            .collect();
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}

async fn tun_dump(addresses: &[IpNet], name: Option<&str>, mtu: u16) -> Result<()> {
    let tun = Tun::create(name, addresses, mtu).context("creating TUN device (needs root)")?;
    tracing::info!(interface = tun.name(), ?addresses, mtu, "TUN device up");
    let mut rx = vpnd::tun::TunRx::new(usize::from(mtu));
    loop {
        tokio::select! {
            r = tun.recv_batch(&mut rx) => {
                r?;
                for packet in rx.packets() {
                    let n = packet.len();
                    match IpHeader::parse(packet) {
                        Some(h) => tracing::info!(
                            "{} {} -> {} proto {} len {n}",
                            if h.src.is_ipv4() { "IPv4" } else { "IPv6" },
                            h.src, h.dst, h.protocol
                        ),
                        None => tracing::info!("non-IP packet, len {n}"),
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}
