use crate::config::{ServerConfig, load_secret_key, parse_endpoint_id};
use crate::policy::TargetPolicy;
use crate::protocol::{
    ALPN, Request, Response, Status, read_request, relay_tcp_and_quic, write_response,
};
use anyhow::{Context, Result, bail};
use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher};
use iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, IdleTimeout, QuicTransportConfig, presets,
};
use iroh::{Endpoint, EndpointId, RelayMode, SecretKey};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct ClientAllowlistHook {
    allowed: Arc<HashSet<EndpointId>>,
}

impl EndpointHooks for ClientAllowlistHook {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        let remote = conn.remote_id();
        if self.allowed.contains(&remote) {
            AfterHandshakeOutcome::Accept
        } else {
            warn!(remote_id = %remote, "rejecting unauthorized peer after handshake");
            AfterHandshakeOutcome::Reject {
                error_code: 1u32.into(),
                reason: b"unauthorized".to_vec(),
            }
        }
    }
}

pub fn build_server_transport_config(max_streams: u32) -> Result<QuicTransportConfig> {
    let idle = IdleTimeout::try_from(Duration::from_secs(20)).context("invalid idle timeout")?;
    Ok(QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(max_streams.into())
        .max_concurrent_uni_streams(0u32.into())
        .keep_alive_interval(Duration::from_secs(5))
        .max_idle_timeout(Some(idle))
        .build())
}

pub async fn build_server_endpoint(
    secret_key: SecretKey,
    allowed_clients: Arc<HashSet<EndpointId>>,
    listen_port: u16,
    max_streams: u32,
    relay_mode: RelayMode,
    publish_n0: bool,
    bind_loopback_only: bool,
) -> Result<Endpoint> {
    let transport = build_server_transport_config(max_streams)?;

    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(relay_mode)
        .transport_config(transport)
        .hooks(ClientAllowlistHook {
            allowed: allowed_clients,
        });

    if publish_n0 {
        // PkarrPublisher::n0_dns() defaults to AddrFilter::relay_only(), so the server's
        // home public IP is never published to public DNS/pkarr.
        builder = builder
            .address_lookup(PkarrPublisher::n0_dns())
            .address_lookup(DnsAddressLookup::n0_dns());
    }

    if bind_loopback_only {
        builder = builder
            .clear_ip_transports()
            .bind_addr(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                listen_port,
            ))
            .context("failed to configure loopback bind address")?;
    } else if listen_port != 0 {
        builder = builder
            .clear_ip_transports()
            .bind_addr(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                listen_port,
            ))
            .context("failed to configure IPv4 bind address")?
            .bind_addr(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                listen_port,
            ))
            .context("failed to configure IPv6 bind address")?;
    }

    builder
        .bind()
        .await
        .context("failed to bind iroh server endpoint")
}

pub async fn run_server(cfg: ServerConfig) -> Result<()> {
    let secret_key = load_secret_key(&cfg.key_file)?;
    let mut allowed = HashSet::new();
    for raw in &cfg.allowed_clients {
        allowed.insert(parse_endpoint_id(raw)?);
    }
    if allowed.is_empty() {
        bail!("allowed_clients must not be empty");
    }
    let allowed = Arc::new(allowed);

    let policy = Arc::new(TargetPolicy::new(
        cfg.allow.clone(),
        cfg.hosts.clone(),
        cfg.require_interface_ip,
    ));

    let endpoint = build_server_endpoint(
        secret_key,
        Arc::clone(&allowed),
        cfg.listen_port,
        cfg.max_streams,
        RelayMode::Default,
        true,
        false,
    )
    .await?;

    info!(
        endpoint_id = %endpoint.id(),
        listen_port = cfg.listen_port,
        allowed_clients = allowed.len(),
        max_streams = cfg.max_streams,
        "iroh-proxy server listening"
    );

    let sem = Arc::new(Semaphore::new(cfg.max_streams as usize));
    let connect_timeout = Duration::from_secs(cfg.connect_timeout_secs);

    tokio::select! {
        res = serve_endpoint(endpoint.clone(), allowed, policy, sem, connect_timeout) => res?,
        _ = shutdown_signal() => {
            info!("shutting down iroh-proxy server");
        }
    }

    endpoint.close().await;
    Ok(())
}

pub async fn serve_endpoint(
    endpoint: Endpoint,
    allowed: Arc<HashSet<EndpointId>>,
    policy: Arc<TargetPolicy>,
    sem: Arc<Semaphore>,
    connect_timeout: Duration,
) -> Result<()> {
    while let Some(incoming) = endpoint.accept().await {
        let allowed = Arc::clone(&allowed);
        let policy = Arc::clone(&policy);
        let sem = Arc::clone(&sem);
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(err) => {
                    debug!(error = %err, "incoming connection handshake failed");
                    return;
                }
            };
            let remote = conn.remote_id();
            if !allowed.contains(&remote) {
                warn!(remote_id = %remote, "closing unauthorized connection");
                conn.close(1u32.into(), b"unauthorized");
                return;
            }
            info!(remote_id = %remote, "authorized client connected");
            tokio::spawn(crate::paths::log_path_changes(conn.clone(), true));
            handle_client_connection(conn, policy, sem, connect_timeout).await;
            info!(remote_id = %remote, "client disconnected");
        });
    }
    Ok(())
}

async fn handle_client_connection(
    conn: Connection,
    policy: Arc<TargetPolicy>,
    sem: Arc<Semaphore>,
    connect_timeout: Duration,
) {
    let remote = conn.remote_id();
    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(err) => {
                debug!(remote_id = %remote, error = %err, "accept_bi ended");
                break;
            }
        };

        let permit = match Arc::clone(&sem).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(remote_id = %remote, "max_streams reached, rejecting stream");
                let mut send = send;
                let _ = write_response(
                    &mut send,
                    &Response::err(Status::ConnectFailed, "server busy"),
                )
                .await;
                let _ = send.finish();
                continue;
            }
        };

        let policy = Arc::clone(&policy);
        tokio::spawn(async move {
            let _permit = permit;
            handle_stream(remote, send, recv, policy, connect_timeout).await;
        });
    }
}

async fn handle_stream(
    remote: EndpointId,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    policy: Arc<TargetPolicy>,
    connect_timeout: Duration,
) {
    let req = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_request(&mut recv)).await {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            debug!(remote_id = %remote, error = %err, "bad proxy request");
            let _ = write_response(
                &mut send,
                &Response::err(Status::BadRequest, "malformed request"),
            )
            .await;
            let _ = send.finish();
            return;
        }
        Err(_) => {
            debug!(remote_id = %remote, "request header timeout");
            let _ = send.reset(2u32.into());
            return;
        }
    };

    match req {
        Request::Ping => {
            let _ = write_response(&mut send, &Response::ok()).await;
            let _ = send.finish();
        }
        Request::ConnectTcp { target, port } => {
            let addrs = match policy.resolve_and_authorize(&target, port).await {
                Ok(addrs) => addrs,
                Err(pe) => {
                    debug!(
                        remote_id = %remote,
                        target = %target,
                        port = port,
                        reason = pe.message(),
                        "denied target"
                    );
                    let _ =
                        write_response(&mut send, &Response::err(pe.status(), pe.message())).await;
                    let _ = send.finish();
                    return;
                }
            };

            let tcp = match dial_first_allowed(&addrs, connect_timeout).await {
                Ok(stream) => stream,
                Err(err) => {
                    debug!(
                        remote_id = %remote,
                        target = %target,
                        port = port,
                        error = %err,
                        "upstream dial failed"
                    );
                    let _ = write_response(
                        &mut send,
                        &Response::err(Status::ConnectFailed, "upstream connect failed"),
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }
            };

            if write_response(&mut send, &Response::ok()).await.is_err() {
                return;
            }
            let (tx, rx) = relay_tcp_and_quic(tcp, send, recv).await;
            debug!(
                remote_id = %remote,
                target = %target,
                port = port,
                tx_bytes = tx,
                rx_bytes = rx,
                "stream closed"
            );
        }
    }
}

async fn dial_first_allowed(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream> {
    let mut last_err = None;
    for &addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = Some(anyhow::Error::from(e)),
            Err(_) => last_err = Some(anyhow::anyhow!("connect to {addr} timed out")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no candidate addresses")))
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
