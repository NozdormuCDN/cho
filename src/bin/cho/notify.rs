use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use cho::{ChoError, ChoNodeHandle, server::probe_local};

pub(super) struct Supervisor {
    socket: UnixDatagram,
    interval: Option<Duration>,
}

impl Supervisor {
    #[expect(
        clippy::disallowed_methods,
        reason = "read the supervisor environment at the daemon entry point"
    )]
    pub(super) fn from_env() -> Result<Option<Self>, ChoError> {
        let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(None);
        };
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        if let Some(name) = path.as_bytes().strip_prefix(b"@") {
            #[cfg(target_os = "linux")]
            {
                use std::os::linux::net::SocketAddrExt as _;
                use std::os::unix::net::SocketAddr;
                socket.connect_addr(&SocketAddr::from_abstract_name(name)?)?;
            }
            #[cfg(not(target_os = "linux"))]
            return Err(ChoError::Config(
                "abstract NOTIFY_SOCKET requires Linux".to_owned(),
            ));
        } else {
            socket.connect(path)?;
        }
        let interval = std::env::var_os("WATCHDOG_USEC")
            .map(|value| value.to_string_lossy().parse::<u64>())
            .transpose()
            .map_err(|_| ChoError::Config("invalid WATCHDOG_USEC".to_owned()))?
            .filter(|&usec| usec > 0)
            .map(|usec| Duration::from_micros(usec) / 2);
        Ok(Some(Self { socket, interval }))
    }

    pub(super) async fn monitor(&self, handle: &ChoNodeHandle) -> Result<(), ChoError> {
        let path = handle
            .unix_socket_path()
            .ok_or_else(|| ChoError::Config("local readiness requires a Unix socket".to_owned()))?;
        let mut message: &[u8] = b"READY=1";
        loop {
            let status = probe_local(path, None).await?;
            if status.header.member_id != handle.raft().node_id()
                || status.header.cluster_id != handle.raft().mvcc().cluster_id()
            {
                return Err(ChoError::Config(
                    "unexpected node on local socket".to_owned(),
                ));
            }
            self.socket.send(message)?;
            let Some(interval) = self.interval else {
                return std::future::pending().await;
            };
            tokio::time::sleep(interval).await;
            message = b"WATCHDOG=1";
        }
    }

    pub(super) fn stopping(&self) -> Result<(), ChoError> {
        self.socket.send(b"STOPPING=1")?;
        Ok(())
    }
}
