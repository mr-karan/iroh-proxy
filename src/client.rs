use crate::config::{
    ClientConfig, Forward, default_status_socket_path, load_secret_key, parse_endpoint_id,
};
use crate::net;
use crate::pac::{handle_pac_http, render_pac_script};
use crate::protocol::{
    ALPN, Request, Status, TargetAddr, read_response, relay_tcp_and_quic, write_request,
};
use crate::socks5::{
    REP_GENERAL_FAILURE, REP_SUCCEEDED, accept_socks5_request, send_socks5_reply,
    status_to_socks5_reply,
};
use anyhow::{Context, Result, bail};
use iroh::address_lookup::{DnsAddressLookup, PkarrResolver};
use iroh::endpoint::{Connection, IdleTimeout, QuicTransportConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(12);
const PING_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_PROBE_GAP: Duration = Duration::from_secs(10);
const SUSPEND_JUMP_MS: i64 = 3000;

#[derive(Debug, Clone)]
pub enum ConnectTarget {
    Id(EndpointId),
    Addr(EndpointAddr),
}

impl ConnectTarget {
    pub fn id(&self) -> EndpointId {
        match self {
            Self::Id(id) => *id,
            Self::Addr(addr) => addr.id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub connected: bool,
    pub server_id: String,
    pub path_kind: String,
    pub rtt_ms: Option<u64>,
    pub active_streams: u64,
    pub total_streams: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub uptime_secs: u64,
    pub last_error: Option<String>,
}

struct ActiveConn {
    conn: Connection,
    last_verified: Instant,
}

pub struct ClientState {
    endpoint: Endpoint,
    target: ConnectTarget,
    conn: Mutex<Option<ActiveConn>>,
    connect_lock: Mutex<()>,
    last_error: Mutex<Option<String>>,
    started_at: Instant,
    active_streams: AtomicU64,
    total_streams: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
}

impl ClientState {
    pub fn new(endpoint: Endpoint, target: ConnectTarget) -> Self {
        Self {
            endpoint,
            target,
            conn: Mutex::new(None),
            connect_lock: Mutex::new(()),
            last_error: Mutex::new(None),
            started_at: Instant::now(),
            active_streams: AtomicU64::new(0),
            total_streams: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
        }
    }

    pub async fn invalidate_connection(&self, expected: Option<&Connection>) {
        let mut guard = self.conn.lock().await;
        if let Some(active) = guard.take() {
            if let Some(exp) = expected
                && active.conn.stable_id() != exp.stable_id()
            {
                *guard = Some(active);
                return;
            }
            active.conn.close(0u32.into(), b"reconnect");
        }
    }

    pub async fn ensure_connected(&self) -> Result<(Connection, bool)> {
        // Fast path: check cached connection.
        let cached = {
            let guard = self.conn.lock().await;
            guard.as_ref().and_then(|active| {
                if active.conn.close_reason().is_none() {
                    Some((active.conn.clone(), active.last_verified))
                } else {
                    None
                }
            })
        };

        if let Some((conn, last_verified)) = cached {
            if last_verified.elapsed() > IDLE_PROBE_GAP {
                if ping_connection(&conn).await.is_ok() {
                    let mut guard = self.conn.lock().await;
                    if let Some(active) = guard.as_mut()
                        && active.conn.stable_id() == conn.stable_id()
                    {
                        active.last_verified = Instant::now();
                    }
                    return Ok((conn, true));
                }
                warn!("cached QUIC connection failed idle ping probe; reconnecting");
                self.invalidate_connection(Some(&conn)).await;
            } else {
                return Ok((conn, true));
            }
        }

        // Single-flight reconnect.
        let _connect_guard = self.connect_lock.lock().await;
        {
            let guard = self.conn.lock().await;
            if let Some(active) = guard.as_ref()
                && active.conn.close_reason().is_none()
            {
                return Ok((active.conn.clone(), true));
            }
        }

        let dial_res = match &self.target {
            ConnectTarget::Id(id) => {
                tokio::time::timeout(CONNECT_TIMEOUT, self.endpoint.connect(*id, ALPN)).await
            }
            ConnectTarget::Addr(addr) => {
                tokio::time::timeout(CONNECT_TIMEOUT, self.endpoint.connect(addr.clone(), ALPN))
                    .await
            }
        };

        let conn = match dial_res {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                let msg = format!("connect failed: {e}");
                *self.last_error.lock().await = Some(msg.clone());
                bail!("{msg}");
            }
            Err(_) => {
                let msg = "connect timed out".to_string();
                *self.last_error.lock().await = Some(msg.clone());
                bail!("{msg}");
            }
        };

        *self.last_error.lock().await = None;
        info!(server_id = %self.target.id(), "connected to iroh-proxy server");
        tokio::spawn(crate::paths::log_path_changes(conn.clone(), false));

        let mut guard = self.conn.lock().await;
        *guard = Some(ActiveConn {
            conn: conn.clone(),
            last_verified: Instant::now(),
        });
        Ok((conn, false))
    }

    pub async fn open_proxied_stream(
        &self,
        target: &TargetAddr,
        port: u16,
    ) -> Result<(
        iroh::endpoint::SendStream,
        iroh::endpoint::RecvStream,
        Status,
        String,
    )> {
        let (conn, was_reused) = self.ensure_connected().await?;
        match try_open_stream(&conn, target, port).await {
            Ok(ok) => {
                self.mark_verified(&conn).await;
                Ok(ok)
            }
            Err(err) if was_reused => {
                warn!(error = %err, "stream open failed on reused connection; retrying once");
                self.invalidate_connection(Some(&conn)).await;
                let (fresh_conn, _) = self.ensure_connected().await?;
                let res = try_open_stream(&fresh_conn, target, port).await?;
                self.mark_verified(&fresh_conn).await;
                Ok(res)
            }
            Err(err) => Err(err),
        }
    }

    async fn mark_verified(&self, conn: &Connection) {
        let mut guard = self.conn.lock().await;
        if let Some(active) = guard.as_mut()
            && active.conn.stable_id() == conn.stable_id()
        {
            active.last_verified = Instant::now();
        }
    }

    pub async fn status_report(&self) -> StatusReport {
        let (connected, path_kind, rtt_ms) = {
            let guard = self.conn.lock().await;
            if let Some(active) = guard.as_ref()
                && active.conn.close_reason().is_none()
            {
                match crate::paths::current_path(&active.conn) {
                    Some(path) => (true, path.kind.to_string(), Some(path.rtt_ms)),
                    None => (true, "unknown".to_string(), None),
                }
            } else {
                (false, "disconnected".to_string(), None)
            }
        };

        StatusReport {
            connected,
            server_id: self.target.id().to_string(),
            path_kind,
            rtt_ms,
            active_streams: self.active_streams.load(Ordering::Relaxed),
            total_streams: self.total_streams.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            uptime_secs: self.started_at.elapsed().as_secs(),
            last_error: self.last_error.lock().await.clone(),
        }
    }
}

async fn ping_connection(conn: &Connection) -> Result<()> {
    tokio::time::timeout(PING_TIMEOUT, async {
        let (mut send, mut recv) = conn.open_bi().await?;
        write_request(&mut send, &Request::Ping).await?;
        let _ = send.finish();
        let resp = read_response(&mut recv).await?;
        if resp.status != Status::Ok {
            bail!("ping returned {:?}", resp.status);
        }
        Ok(())
    })
    .await
    .context("ping timed out")?
}

async fn try_open_stream(
    conn: &Connection,
    target: &TargetAddr,
    port: u16,
) -> Result<(
    iroh::endpoint::SendStream,
    iroh::endpoint::RecvStream,
    Status,
    String,
)> {
    let (mut send, mut recv) = conn.open_bi().await.context("open_bi failed")?;
    let req = Request::ConnectTcp {
        target: target.clone(),
        port,
    };
    write_request(&mut send, &req)
        .await
        .context("write_request failed")?;
    let resp = tokio::time::timeout(RESPONSE_TIMEOUT, read_response(&mut recv))
        .await
        .context("timed out waiting for server response")?
        .context("failed reading server response")?;
    Ok((send, recv, resp.status, resp.message))
}

pub fn build_client_transport_config() -> Result<QuicTransportConfig> {
    let idle = IdleTimeout::try_from(Duration::from_secs(20)).context("invalid idle timeout")?;
    // Strictly enforce 1-way outbound at the QUIC protocol layer: reject all server-initiated streams.
    Ok(QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .keep_alive_interval(Duration::from_secs(5))
        .max_idle_timeout(Some(idle))
        .build())
}

pub async fn build_client_endpoint(
    secret_key: SecretKey,
    relay_mode: RelayMode,
    use_n0_lookup: bool,
    bind_loopback_only: bool,
) -> Result<Endpoint> {
    let transport = build_client_transport_config()?;

    // Client registers NO ALPNs, NEVER calls accept(), and installs NO publisher/mDNS
    // so it never leaks office/home IPs or advertises on foreign LANs.
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .relay_mode(relay_mode)
        .transport_config(transport);

    if use_n0_lookup {
        builder = builder
            .address_lookup(DnsAddressLookup::n0_dns())
            .address_lookup(PkarrResolver::n0_dns());
    }

    if bind_loopback_only {
        builder = builder
            .clear_ip_transports()
            .bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .context("failed to configure loopback bind address")?;
    }

    builder
        .bind()
        .await
        .context("failed to bind iroh client endpoint")
}

pub async fn run_client(cfg: ClientConfig) -> Result<()> {
    if !cfg.socks_listen.ip().is_loopback()
        || cfg.pac_listen.is_some_and(|pac| !pac.ip().is_loopback())
    {
        bail!("client listeners must bind strictly to loopback");
    }

    let secret_key = load_secret_key(&cfg.key_file)?;
    let server_id = parse_endpoint_id(&cfg.server_id)?;
    let endpoint = build_client_endpoint(secret_key, RelayMode::Default, true, false).await?;

    let state = Arc::new(ClientState::new(
        endpoint.clone(),
        ConnectTarget::Id(server_id),
    ));

    let socks_listener = TcpListener::bind(cfg.socks_listen)
        .await
        .with_context(|| format!("failed to bind SOCKS5 listener on {}", cfg.socks_listen))?;
    let pac_listener = match cfg.pac_listen {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("failed to bind PAC listener on {addr}"))?,
        ),
        None => None,
    };
    let status_path = cfg
        .status_socket
        .clone()
        .unwrap_or_else(default_status_socket_path);
    let status_listener = bind_status_socket(&status_path)?;
    let mut forward_listeners = Vec::with_capacity(cfg.forwards.len());
    for fwd in &cfg.forwards {
        let listener = TcpListener::bind(fwd.listen)
            .await
            .with_context(|| format!("failed to bind forward listener on {}", fwd.listen))?;
        forward_listeners.push((listener, fwd.clone()));
    }

    let pac_body = Arc::new(render_pac_script(cfg.socks_listen, &cfg.pac));
    let expected_uid = cfg.same_uid_only.then(net::current_uid);

    info!(
        endpoint_id = %endpoint.id(),
        server_id = %server_id,
        socks = %cfg.socks_listen,
        pac = ?cfg.pac_listen,
        status_socket = %status_path.display(),
        forwards = cfg.forwards.len(),
        same_uid_only = cfg.same_uid_only,
        "iroh-proxy client running"
    );

    let supervisor_state = Arc::clone(&state);
    let supervisor = tokio::spawn(async move {
        run_connection_supervisor(supervisor_state).await;
    });

    let suspend_state = Arc::clone(&state);
    let suspend_watcher = tokio::spawn(async move {
        run_suspend_watcher(suspend_state).await;
    });

    let socks_state = Arc::clone(&state);
    let socks_task = tokio::spawn(async move {
        serve_socks5_listener(socks_listener, socks_state, expected_uid).await;
    });

    let pac_task = pac_listener.map(|listener| {
        let port = listener.local_addr().map_or(0, |a| a.port());
        tokio::spawn(async move {
            serve_pac_listener(listener, port, pac_body).await;
        })
    });

    let status_state = Arc::clone(&state);
    let status_task = tokio::spawn(async move {
        serve_status_listener(status_listener, status_state).await;
    });

    let forward_tasks: Vec<_> = forward_listeners
        .into_iter()
        .map(|(listener, fwd)| {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                serve_forward_listener(listener, fwd, state, expected_uid).await;
            })
        })
        .collect();

    shutdown_signal().await;
    info!("shutting down iroh-proxy client");

    for task in &forward_tasks {
        task.abort();
    }

    supervisor.abort();
    suspend_watcher.abort();
    socks_task.abort();
    if let Some(task) = &pac_task {
        task.abort();
    }
    status_task.abort();
    let _ = fs::remove_file(&status_path);
    endpoint.close().await;
    Ok(())
}

pub fn bind_status_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create status socket dir {}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("failed to bind status socket {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub async fn serve_status_listener(listener: UnixListener, state: Arc<ClientState>) {
    while let Ok((mut stream, _)) = listener.accept().await {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let report = state.status_report().await;
            if let Ok(mut json) = serde_json::to_vec(&report) {
                json.push(b'\n');
                let _ = stream.write_all(&json).await;
                let _ = stream.shutdown().await;
            }
        });
    }
}

pub async fn serve_pac_listener(listener: TcpListener, listen_port: u16, pac_body: Arc<String>) {
    while let Ok((stream, _)) = listener.accept().await {
        let body = Arc::clone(&pac_body);
        tokio::spawn(async move {
            handle_pac_http(stream, listen_port, &body).await;
        });
    }
}

pub async fn serve_socks5_listener(
    listener: TcpListener,
    state: Arc<ClientState>,
    verify_uid: Option<u32>,
) {
    let local_addr = listener.local_addr().ok();
    while let Ok((stream, peer_addr)) = listener.accept().await {
        if let (Some(uid), Some(local)) = (verify_uid, local_addr)
            && !net::verify_loopback_peer_uid(peer_addr, local, uid)
        {
            warn!(peer = %peer_addr, "rejected local SOCKS5 connection from mismatched UID");
            continue;
        }
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            handle_socks5_client(stream, state).await;
        });
    }
}

pub async fn serve_forward_listener(
    listener: TcpListener,
    fwd: Forward,
    state: Arc<ClientState>,
    verify_uid: Option<u32>,
) {
    while let Ok((stream, peer_addr)) = listener.accept().await {
        if let Some(uid) = verify_uid
            && !net::verify_loopback_peer_uid(peer_addr, fwd.listen, uid)
        {
            warn!(peer = %peer_addr, listen = %fwd.listen, "rejected local forward connection from mismatched UID");
            continue;
        }
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            handle_forward_client(stream, fwd.target, state).await;
        });
    }
}

async fn handle_forward_client(tcp: TcpStream, target: SocketAddr, state: Arc<ClientState>) {
    let _ = tcp.set_nodelay(true);
    let addr = TargetAddr::Ip(target.ip());
    let (send, recv) = match state.open_proxied_stream(&addr, target.port()).await {
        Ok((send, recv, Status::Ok, _)) => (send, recv),
        Ok((_, _, status, msg)) => {
            debug!(target = %target, status = ?status, msg = %msg, "server refused forward target");
            return;
        }
        Err(err) => {
            debug!(target = %target, error = %err, "failed to open forward stream");
            return;
        }
    };
    relay_counted(tcp, send, recv, &state).await;
}

async fn relay_counted(
    tcp: TcpStream,
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
    state: &ClientState,
) {
    state.active_streams.fetch_add(1, Ordering::Relaxed);
    state.total_streams.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = relay_tcp_and_quic(tcp, send, recv).await;
    state.active_streams.fetch_sub(1, Ordering::Relaxed);
    state.tx_bytes.fetch_add(tx, Ordering::Relaxed);
    state.rx_bytes.fetch_add(rx, Ordering::Relaxed);
}

async fn handle_socks5_client(mut tcp: TcpStream, state: Arc<ClientState>) {
    let _ = tcp.set_nodelay(true);
    let (target, port) =
        match tokio::time::timeout(Duration::from_secs(5), accept_socks5_request(&mut tcp)).await {
            Ok(Ok(req)) => req,
            Ok(Err(err)) => {
                debug!(error = %err, "SOCKS5 handshake rejected");
                return;
            }
            Err(_) => {
                debug!("SOCKS5 handshake timed out");
                return;
            }
        };

    // Log targets at debug level only so user journals never list visited hosts by default.
    debug!(target = %target, port = port, "proxying SOCKS5 CONNECT");

    let (send, recv, status, msg) = match state.open_proxied_stream(&target, port).await {
        Ok(res) => res,
        Err(err) => {
            debug!(target = %target, port = port, error = %err, "failed to open proxied stream");
            send_socks5_reply(&mut tcp, REP_GENERAL_FAILURE).await;
            return;
        }
    };

    if status != Status::Ok {
        debug!(target = %target, port = port, status = ?status, msg = %msg, "server refused target");
        send_socks5_reply(&mut tcp, status_to_socks5_reply(status)).await;
        return;
    }

    send_socks5_reply(&mut tcp, REP_SUCCEEDED).await;
    relay_counted(tcp, send, recv, &state).await;
}

async fn run_connection_supervisor(state: Arc<ClientState>) {
    let mut backoff = Duration::from_millis(500);
    loop {
        match state.ensure_connected().await {
            Ok((conn, _)) => {
                backoff = Duration::from_millis(500);
                conn.closed().await;
                warn!("QUIC connection to server closed; scheduling reconnect");
                state.invalidate_connection(Some(&conn)).await;
            }
            Err(err) => {
                warn!(error = %err, retry_in_ms = backoff.as_millis() as u64, "connect attempt failed");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(15));
            }
        }
    }
}

async fn run_suspend_watcher(state: Arc<ClientState>) {
    let mut last_delta = net::suspend_clock_delta_ms();
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let now_delta = net::suspend_clock_delta_ms();
        if let (Some(prev), Some(curr)) = (last_delta, now_delta)
            && (curr - prev).abs() > SUSPEND_JUMP_MS
        {
            info!(
                jump_ms = curr - prev,
                "detected host suspend/resume; resetting QUIC connection"
            );
            state.invalidate_connection(None).await;
        }
        last_delta = now_delta;
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("install SIGTERM handler");
    tokio::select! {
        _ = ctrl_c => {}
        _ = term.recv() => {}
    }
}
