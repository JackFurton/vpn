use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use vpn_proto::keys::KeyPair;
use vpnd::config::Config;
use vpnd::control::{self, Request};

fn vpnd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vpnd"))
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("vpnd-cli-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn config_text(private: &str, extra: &str) -> String {
    format!("[interface]\nprivate_key = \"{private}\"\naddresses = [\"10.9.0.1/24\"]\n{extra}")
}

fn peer_block(public: &str, allowed: &str) -> String {
    format!("[[peer]]\npublic_key = \"{public}\"\nallowed_ips = [\"{allowed}\"]\n")
}

#[test]
fn check_valid_config_and_warns_on_permissions() {
    let dir = temp_dir("check-ok");
    let path = dir.join("vpn.toml");
    let kp = KeyPair::generate().unwrap();
    let peer = KeyPair::generate().unwrap();
    fs::write(
        &path,
        config_text(
            &kp.private.to_base64(),
            &peer_block(&peer.public.to_base64(), "10.9.0.2/32"),
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let out = vpnd().args(["check", "-c"]).arg(&path).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("config ok"), "{stdout}");
    assert!(stdout.contains(&kp.public.to_base64()), "{stdout}");
    assert!(stdout.contains("addresses: 10.9.0.1/24"), "{stdout}");
    assert!(stdout.contains("peers: 1"), "{stdout}");
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let out = vpnd().args(["check", "-c"]).arg(&path).output().unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("mode 644"), "{stderr}");

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn check_rejects_invalid_config() {
    let dir = temp_dir("check-bad");
    let path = dir.join("bad.toml");
    let kp = KeyPair::generate().unwrap();
    let peer = KeyPair::generate().unwrap();
    fs::write(
        &path,
        config_text(
            &kp.private.to_base64(),
            &peer_block(&peer.public.to_base64(), "10.9.0.5/24"),
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let out = vpnd().args(["check", "-c"]).arg(&path).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("host bits"), "{stderr}");

    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn reload_dry_run_reports_diff_and_refuses_mismatch() {
    let dir = temp_dir("dry-run");
    let sock = dir.join("vpn0.sock");
    let listener = control::bind(&sock).unwrap();

    let server = KeyPair::generate().unwrap();
    let other = KeyPair::generate().unwrap();
    let kept = KeyPair::generate().unwrap();
    let removed = KeyPair::generate().unwrap();
    let added = KeyPair::generate().unwrap();

    let running = Config::parse(&config_text(
        &server.private.to_base64(),
        &format!(
            "mtu = 1420\n{}{}",
            peer_block(&kept.public.to_base64(), "10.9.0.2/32"),
            peer_block(&removed.public.to_base64(), "10.9.0.3/32"),
        ),
    ))
    .unwrap();
    let routes = vpnd::routes::plan(&running);
    let applied = Arc::new(AtomicBool::new(false));
    let applied_flag = Arc::clone(&applied);

    let task = tokio::spawn(control::serve(listener, move |req| {
        let res = match req {
            Request::Reload(_) => {
                applied_flag.store(true, Ordering::SeqCst);
                Ok(vec!["applied".into()])
            }
            Request::ReloadDryRun(new) => {
                control::check(&running, &routes, &new).map(|mut notes| {
                    let c = control::peer_changes(&running, &new);
                    notes.insert(
                        0,
                        format!(
                            "dry run: peers: {} added, {} removed, {} kept",
                            c.added, c.removed, c.kept
                        ),
                    );
                    notes
                })
            }
            Request::Show => Err("unused".into()),
        };
        async move { res }
    }));

    let next_path = dir.join("next.toml");
    fs::write(
        &next_path,
        config_text(
            &server.private.to_base64(),
            &format!(
                "mtu = 1380\n{}{}",
                peer_block(&kept.public.to_base64(), "10.9.0.2/32"),
                peer_block(&added.public.to_base64(), "10.10.0.4/32"),
            ),
        ),
    )
    .unwrap();
    let bad_key_path = dir.join("wrong-key.toml");
    fs::write(&bad_key_path, config_text(&other.private.to_base64(), "")).unwrap();

    let next_path_cli = next_path.clone();
    let sock_cli = sock.clone();
    let out = tokio::task::spawn_blocking(move || {
        vpnd()
            .args(["reload", "--dry-run", "-c"])
            .arg(&next_path_cli)
            .args(["--control"])
            .arg(&sock_cli)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dry run: peers: 1 added, 1 removed, 1 kept"),
        "{stdout}"
    );
    assert!(stdout.contains("mtu changed; restart to apply"), "{stdout}");
    assert!(
        stdout.contains("10.10.0.4/32 has no route into the tunnel until restart"),
        "{stdout}"
    );

    let sock_cli = sock.clone();
    let out = tokio::task::spawn_blocking(move || {
        vpnd()
            .args(["reload", "--dry-run", "-c"])
            .arg(&bad_key_path)
            .args(["--control"])
            .arg(&sock_cli)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("private_key differs"), "{stderr}");

    task.abort();
    let _ = task.await;
    assert!(
        !applied.load(Ordering::SeqCst),
        "dry-run must not apply reload"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn init_peer_add_and_peer_rm_end_to_end() {
    let dir = temp_dir("manage");
    let server = dir.join("server.toml");
    let laptop = dir.join("laptop.toml");
    let phone = dir.join("phone.toml");

    // 1. vpnd init writes valid 0600 server config and refuses overwrite without --force.
    let out = vpnd()
        .args([
            "init",
            "-o",
            server.to_str().unwrap(),
            "--address",
            "10.8.0.1/24",
            "--listen-port",
            "51820",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::metadata(&server).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let dup = vpnd()
        .args([
            "init",
            "-o",
            server.to_str().unwrap(),
            "--address",
            "10.8.0.1/24",
        ])
        .output()
        .unwrap();
    assert!(!dup.status.success());

    // 2. peer add auto-allocates 10.8.0.2/32 and writes 0600 client config.
    let out = vpnd()
        .args([
            "peer",
            "add",
            "-c",
            server.to_str().unwrap(),
            "--name",
            "laptop",
            "--endpoint",
            "vpn.example.com:51820",
            "--full-tunnel",
            "--dns",
            "10.8.0.1",
            "--out",
            laptop.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("allowed ips: 10.8.0.2/32"), "{stdout}");
    assert_eq!(
        fs::metadata(&laptop).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let laptop_cfg = Config::load(&laptop).unwrap();
    assert_eq!(
        laptop_cfg.interface.addresses,
        vec!["10.8.0.2/24".parse().unwrap()]
    );
    assert_eq!(
        laptop_cfg.interface.dns,
        vec!["10.8.0.1".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(
        laptop_cfg.peers[0].allowed_ips,
        vec!["0.0.0.0/0".parse().unwrap()]
    );

    // 3. Second peer gets 10.8.0.3/32; duplicate name is rejected.
    let bad = vpnd()
        .args([
            "peer",
            "add",
            "-c",
            server.to_str().unwrap(),
            "--name",
            "laptop",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());

    let out = vpnd()
        .args([
            "peer",
            "add",
            "-c",
            server.to_str().unwrap(),
            "--name",
            "phone",
            "--endpoint",
            "vpn.example.com:51820",
            "--out",
            phone.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("10.8.0.3/32"));

    let out = vpnd()
        .args([
            "peer",
            "add",
            "-c",
            server.to_str().unwrap(),
            "--name",
            "tablet",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tablet_stdout = String::from_utf8_lossy(&out.stdout);
    let priv_line = tablet_stdout
        .lines()
        .find_map(|l| l.strip_prefix("private key: "))
        .expect("peer add without --out should print generated private key");
    let tablet_priv: vpn_proto::keys::PrivateKey = priv_line.parse().unwrap();
    assert!(
        tablet_stdout.contains(&tablet_priv.public_key().to_base64()),
        "{tablet_stdout}"
    );
    assert!(
        vpnd()
            .args(["peer", "rm", "-c", server.to_str().unwrap(), "tablet"])
            .output()
            .unwrap()
            .status
            .success()
    );

    // 4. vpnd check surfaces both peer names.
    let check = vpnd().args(["check", "-c"]).arg(&server).output().unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    assert!(
        String::from_utf8_lossy(&check.stdout).contains("peers: 2 (laptop, phone)"),
        "{}",
        String::from_utf8_lossy(&check.stdout)
    );

    // 5. peer rm removes laptop by name and leaves phone intact.
    let rm = vpnd()
        .args(["peer", "rm", "-c", server.to_str().unwrap(), "laptop"])
        .output()
        .unwrap();
    assert!(
        rm.status.success(),
        "{}",
        String::from_utf8_lossy(&rm.stderr)
    );
    let remaining = Config::load(&server).unwrap();
    assert_eq!(remaining.peers.len(), 1);
    assert_eq!(remaining.peers[0].name.as_deref(), Some("phone"));

    // Removing unknown peer fails cleanly.
    let rm_missing = vpnd()
        .args(["peer", "rm", "-c", server.to_str().unwrap(), "laptop"])
        .output()
        .unwrap();
    assert!(!rm_missing.status.success());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn generates_shell_completions() {
    for shell in ["bash", "zsh", "fish"] {
        let out = vpnd().args(["completions", shell]).output().unwrap();
        assert!(
            out.status.success(),
            "{shell}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("vpnd"), "{shell}: empty completions");
    }
}

#[test]
fn pskgen_and_peer_add_with_psk() {
    let psk_out = vpnd().arg("pskgen").output().unwrap();
    assert!(psk_out.status.success());
    let psk_str = String::from_utf8_lossy(&psk_out.stdout);
    let psk: vpn_proto::keys::PresharedKey = psk_str.trim().parse().unwrap();
    assert_eq!(psk.as_bytes().len(), 32);

    let dir = temp_dir("psk");
    let server = dir.join("server.toml");
    let client = dir.join("client.toml");
    assert!(
        vpnd()
            .args([
                "init",
                "-o",
                server.to_str().unwrap(),
                "--address",
                "10.8.0.1/24",
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    let out = vpnd()
        .args([
            "peer",
            "add",
            "-c",
            server.to_str().unwrap(),
            "--name",
            "laptop",
            "--psk",
            "--out",
            client.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let srv = Config::load(&server).unwrap();
    let cli = Config::load(&client).unwrap();
    let initial_psk = srv.peers[0].preshared_key.clone().unwrap();
    assert_eq!(Some(initial_psk.clone()), cli.peers[0].preshared_key);

    // Rotate PSK and verify both configs get the same new key.
    let rot = vpnd()
        .args([
            "peer",
            "rotate-psk",
            "-c",
            server.to_str().unwrap(),
            "laptop",
            "--out",
            client.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rot.status.success(),
        "{}",
        String::from_utf8_lossy(&rot.stderr)
    );
    let srv2 = Config::load(&server).unwrap();
    let cli2 = Config::load(&client).unwrap();
    let rotated_psk = srv2.peers[0].preshared_key.clone().unwrap();
    assert_ne!(rotated_psk, initial_psk);
    assert_eq!(Some(rotated_psk), cli2.peers[0].preshared_key);

    // Export invite, import via stdin into a 0600 file, and render QR code.
    let exp = vpnd()
        .args(["peer", "export", "-c", client.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        exp.status.success(),
        "{}",
        String::from_utf8_lossy(&exp.stderr)
    );
    let invite = String::from_utf8(exp.stdout).unwrap();
    assert!(invite.starts_with("vpnd1:"), "{invite}");

    let imported = dir.join("imported.toml");
    let mut child = vpnd()
        .args(["peer", "import", "-", "-o", imported.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), invite.as_bytes()).unwrap();
    let imp = child.wait_with_output().unwrap();
    assert!(
        imp.status.success(),
        "{}",
        String::from_utf8_lossy(&imp.stderr)
    );
    assert_eq!(
        fs::metadata(&imported).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        Config::load(&imported).unwrap().peers[0].preshared_key,
        cli2.peers[0].preshared_key
    );

    let qr = vpnd()
        .args(["peer", "qr", "-c", imported.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        qr.status.success(),
        "{}",
        String::from_utf8_lossy(&qr.stderr)
    );
    let qr_text = String::from_utf8_lossy(&qr.stdout);
    assert!(qr_text.contains('▀') || qr_text.contains('▄') || qr_text.contains('█'));

    fs::remove_dir_all(dir).unwrap();
}
