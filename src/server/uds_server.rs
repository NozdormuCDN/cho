//! Unix Domain Socket (`/run/cho/cho.sock`) length-prefixed `postcard` fast-path server.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::proto::fast_rpc::{DEFAULT_MAX_FAST_FRAME_BYTES, read_fast_frame, write_fast_frame};
use crate::proto::{ChoFastRequest, ChoFastResponse};
use crate::raft::RaftNode;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use crate::server::config::ChoError;

/// Binds and spawns the Unix Domain Socket `postcard` fast-path listener at `socket_path`
/// (`0o750` parent directory, `0o600` root-only socket mode for Hearthstone OS).
///
/// # Errors
///
/// Returns [`ChoError::Io`] if creating the parent directory or binding the socket fails.
pub(crate) fn spawn_unix_socket_server(
    socket_path: &Path,
    raft: Arc<RaftNode>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, ChoError> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o750));
    }
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600));
    let owned_path: PathBuf = socket_path.to_path_buf();

    let handle = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = conns.join_next(), if !conns.is_empty() => {}
                accept_res = listener.accept() => {
                    let Ok((stream, _addr)) = accept_res else {
                        continue;
                    };
                    let raft_c = Arc::clone(&raft);
                    conns.spawn(async move {
                        serve_unix_connection(raft_c, stream).await;
                    });
                }
            }
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
        let _ = fs::remove_file(&owned_path);
    });
    Ok(handle)
}

async fn serve_unix_connection(raft: Arc<RaftNode>, mut stream: UnixStream) {
    loop {
        let Ok(Some(req_opt)) =
            read_fast_frame::<_, ChoFastRequest>(&mut stream, DEFAULT_MAX_FAST_FRAME_BYTES).await
        else {
            break;
        };

        match req_opt {
            ChoFastRequest::Watch(create) => {
                let mut sub = match raft.subscribe_watch_live(create) {
                    Ok(sub) => sub,
                    Err(err) => {
                        if write_fast_frame(
                            &mut stream,
                            &ChoFastResponse::Error(err),
                            DEFAULT_MAX_FAST_FRAME_BYTES,
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                        continue;
                    }
                };
                while let Some(item) = sub.rx.recv().await {
                    let is_canceled = item.canceled;
                    if write_fast_frame(
                        &mut stream,
                        &ChoFastResponse::WatchItem(item),
                        DEFAULT_MAX_FAST_FRAME_BYTES,
                    )
                    .await
                    .is_err()
                        || is_canceled
                    {
                        return;
                    }
                }
                return;
            }
            other => {
                let resp = raft.execute_fast(other, true).await;
                if write_fast_frame(&mut stream, &resp, DEFAULT_MAX_FAST_FRAME_BYTES)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}
