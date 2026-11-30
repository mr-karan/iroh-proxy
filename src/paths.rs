//! The connection's current path, and a log line whenever it switches between
//! direct and relay.
use iroh::endpoint::Connection;
use std::time::Duration;
use tracing::info;

const POLL: Duration = Duration::from_secs(5);

pub struct CurrentPath {
    pub kind: &'static str,
    pub remote_addr: String,
    pub rtt_ms: u64,
}

/// The selected path, or the first open one: the dialing side may not mark
/// any path as selected.
pub fn current_path(conn: &Connection) -> Option<CurrentPath> {
    let paths = conn.paths();
    let path = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next())?;
    let kind = if path.is_ip() {
        "direct"
    } else if path.is_relay() {
        "relay"
    } else {
        "other"
    };
    Some(CurrentPath {
        kind,
        remote_addr: path.remote_addr().to_string(),
        rtt_ms: path.rtt().as_millis() as u64,
    })
}

/// Runs until the connection closes. The laptop passes `with_addr = false`, so
/// its journal never records network addresses.
pub async fn log_path_changes(conn: Connection, with_addr: bool) {
    let mut last: Option<String> = None;
    loop {
        if let Some(path) = current_path(&conn) {
            let desc = if with_addr {
                format!("{} {}", path.kind, path.remote_addr)
            } else {
                path.kind.to_string()
            };
            if last.as_ref() != Some(&desc) {
                info!(remote_id = %conn.remote_id(), path = %desc, rtt_ms = path.rtt_ms, "selected path changed");
                last = Some(desc);
            }
        }
        tokio::select! {
            _ = conn.closed() => return,
            _ = tokio::time::sleep(POLL) => {}
        }
    }
}
