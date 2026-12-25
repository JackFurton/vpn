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
