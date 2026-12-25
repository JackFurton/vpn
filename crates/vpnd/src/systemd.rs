//! Minimal `sd_notify(3)` support for systemd `Type=notify`.
//!
//! Only sends the two states vpnd needs (`READY=1` and `STOPPING=1`) over the
//! Unix datagram socket in `NOTIFY_SOCKET`. When `NOTIFY_SOCKET` is unset
//! (outside systemd), every call is a no-op.

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::unix::net::{SocketAddr, UnixDatagram};

/// Tells systemd setup (including privilege drop) is finished and the tunnel
/// is ready to serve.
pub fn notify_ready() {
    send("READY=1");
}

/// Tells systemd shutdown has started.
pub fn notify_stopping() {
    send("STOPPING=1");
}

#[cfg(unix)]
fn send(state: &str) {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    if let Err(err) = send_to(socket.as_os_str(), state) {
        tracing::debug!(%err, state, "sd_notify failed");
    }
}

#[cfg(not(unix))]
fn send(_state: &str) {}

#[cfg(unix)]
fn send_to(socket: &OsStr, state: &str) -> io::Result<()> {
    let bytes = socket.as_encoded_bytes();
    if bytes.is_empty() {
        return Ok(());
    }
    let addr = if bytes.starts_with(b"@") {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            SocketAddr::from_abstract_name(&bytes[1..])?
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "abstract Unix sockets are only supported on Linux",
            ));
        }
    } else {
        SocketAddr::from_pathname(socket)?
    };
    let sock = UnixDatagram::unbound()?;
    sock.send_to_addr(state.as_bytes(), &addr)?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn sends_ready_and_stopping_to_pathname_socket() {
        let dir = std::env::temp_dir().join(format!("vpnd-notify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify.sock");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        send_to(path.as_os_str(), "READY=1").unwrap();
        send_to(path.as_os_str(), "STOPPING=1").unwrap();

        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"STOPPING=1");

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn empty_socket_path_is_a_noop() {
        send_to(OsStr::new(""), "READY=1").unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sends_to_abstract_socket() {
        use std::os::linux::net::SocketAddrExt;

        let name = format!("vpnd-notify-test-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let rx = UnixDatagram::bind_addr(&addr).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let notify_socket = format!("@{name}");
        send_to(OsStr::new(&notify_socket), "READY=1").unwrap();

        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }
}
