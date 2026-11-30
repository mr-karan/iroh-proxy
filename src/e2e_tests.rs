use crate::client::{
    ClientState, ConnectTarget, StatusReport, bind_status_socket, build_client_endpoint,
    serve_forward_listener, serve_pac_listener, serve_socks5_listener, serve_status_listener,
};
use crate::config::{AllowRule, Forward, PacConfig};
use crate::net;
use crate::pac::render_pac_script;
use crate::policy::TargetPolicy;
use crate::server::{build_server_endpoint, serve_endpoint};
use crate::socks5::dial_via_socks5;
use iroh::{RelayMode, SecretKey};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Semaphore;

fn test_key(seed: u8) -> SecretKey {
    SecretKey::from_bytes(&[seed; 32])
}

#[tokio::test]
async fn e2e_socks5_allow_deny_unauthorized_pac_and_status() {
    // 1. Start an upstream echo TCP server on loopback.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Start a second upstream listener on a port NOT in the allowlist.
    let denied_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let denied_addr = denied_listener.local_addr().unwrap();

    // 3. Configure offline loopback server (RelayMode::Disabled, no external network).
    let server_key = test_key(1);
    let client_key = test_key(2);
    let rogue_key = test_key(3);

    let allowed_clients = Arc::new(HashSet::from([client_key.public()]));
    let policy = Arc::new(TargetPolicy::new_for_test(
        vec![AllowRule {
            cidr: "127.0.0.1/32".parse().unwrap(),
            ports: vec![echo_addr.port()],
        }],
        true,
    ));

    let server_ep = build_server_endpoint(
        server_key,
        Arc::clone(&allowed_clients),
        0,
        32,
        RelayMode::Disabled,
        false,
        true,
    )
    .await
    .unwrap();
    let server_addr = server_ep.addr();

    let server_task = tokio::spawn(serve_endpoint(
        server_ep.clone(),
        allowed_clients,
        policy,
        Arc::new(Semaphore::new(32)),
        Duration::from_secs(5),
    ));

    // 4. Verify unauthorized client is rejected by EndpointHooks::after_handshake.
    let rogue_ep = build_client_endpoint(rogue_key, RelayMode::Disabled, false, true)
        .await
        .unwrap();
    let rogue_conn = tokio::time::timeout(
        Duration::from_secs(5),
        rogue_ep.connect(server_addr.clone(), crate::protocol::ALPN),
    )
    .await
    .unwrap();
    match rogue_conn {
        Err(_) => {} // rejected during handshake
        Ok(c) => {
            // If connect returned just before close frame arrived, opening/using a stream must fail.
            let res = tokio::time::timeout(Duration::from_secs(2), async {
                let (mut s, mut r) = c.open_bi().await?;
                s.write_all(&[1, 2]).await?;
                let mut b = [0u8; 4];
                r.read_exact(&mut b).await?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
            assert!(
                matches!(res, Ok(Err(_))),
                "rogue client must be rejected, got {res:?}"
            );
        }
    }
    rogue_ep.close().await;

    // 5. Start authorized client with SOCKS5, hardened PAC, and Unix status socket.
    let client_ep = build_client_endpoint(client_key, RelayMode::Disabled, false, true)
        .await
        .unwrap();
    let state = Arc::new(ClientState::new(
        client_ep.clone(),
        ConnectTarget::Addr(server_addr),
    ));

    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    let socks_task = tokio::spawn(serve_socks5_listener(
        socks_listener,
        Arc::clone(&state),
        Some(net::current_uid()),
    ));

    let pac_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pac_addr = pac_listener.local_addr().unwrap();
    let pac_body = Arc::new(render_pac_script(
        socks_addr,
        &PacConfig {
            proxy_domains: vec!["example.com".into()],
            bypass_domains: vec!["public.example.com".into()],
            proxy_ips: vec!["100.64.0.10".parse().unwrap()],
        },
    ));
    let pac_task = tokio::spawn(serve_pac_listener(pac_listener, pac_addr.port(), pac_body));

    let tmp_dir = std::env::temp_dir().join(format!("iroh-proxy-test-{}", std::process::id()));
    let status_path = tmp_dir.join("status.sock");
    let status_listener = bind_status_socket(&status_path).unwrap();
    let status_task = tokio::spawn(serve_status_listener(status_listener, Arc::clone(&state)));

    // 6. Test allowed SOCKS5 tunnel roundtrip.
    let mut tunneled = dial_via_socks5(socks_addr, "127.0.0.1", echo_addr.port())
        .await
        .unwrap();
    tunneled.write_all(b"hello over iroh").await.unwrap();
    let mut reply = [0u8; 15];
    tunneled.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello over iroh");
    drop(tunneled);

    // 6b. A fixed forward reaches its target with no SOCKS handshake.
    let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_addr = fwd_listener.local_addr().unwrap();
    let fwd_task = tokio::spawn(serve_forward_listener(
        fwd_listener,
        Forward {
            listen: fwd_addr,
            target: echo_addr,
        },
        Arc::clone(&state),
        Some(net::current_uid()),
    ));
    let mut forwarded = TcpStream::connect(fwd_addr).await.unwrap();
    forwarded.write_all(b"hello forwarded").await.unwrap();
    let mut fwd_reply = [0u8; 15];
    forwarded.read_exact(&mut fwd_reply).await.unwrap();
    assert_eq!(&fwd_reply, b"hello forwarded");
    drop(forwarded);
    fwd_task.abort();

    // 7. Test disallowed port is rejected by server policy.
    let denied_res = dial_via_socks5(socks_addr, "127.0.0.1", denied_addr.port()).await;
    assert!(denied_res.is_err(), "disallowed port must fail");

    // 8. Test non-SOCKS5 HTTP traffic to SOCKS5 port is immediately rejected (anti-CSRF/DNS rebinding).
    let mut http_to_socks = TcpStream::connect(socks_addr).await.unwrap();
    http_to_socks
        .write_all(b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n")
        .await
        .unwrap();
    let mut scratch = [0u8; 16];
    let res = http_to_socks.read(&mut scratch).await;
    assert!(
        matches!(res, Ok(0) | Err(_)),
        "SOCKS5 port must close or reset immediately on HTTP bytes, got {res:?}"
    );

    // 9. Test PAC listener enforces Host header (DNS rebinding protection) and serves /proxy.pac.
    let mut bad_host = TcpStream::connect(pac_addr).await.unwrap();
    bad_host
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: evil.example\r\n\r\n")
        .await
        .unwrap();
    let mut bad_resp = String::new();
    bad_host.read_to_string(&mut bad_resp).await.unwrap();
    assert!(bad_resp.starts_with("HTTP/1.1 403 Forbidden"));

    let mut good_pac = TcpStream::connect(pac_addr).await.unwrap();
    let req = format!(
        "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        pac_addr.port()
    );
    good_pac.write_all(req.as_bytes()).await.unwrap();
    let mut good_resp = String::new();
    good_pac.read_to_string(&mut good_resp).await.unwrap();
    assert!(good_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(good_resp.contains(&format!("SOCKS5 {socks_addr}")));

    // 10. Test Unix socket status endpoint.
    let mut status_stream = UnixStream::connect(&status_path).await.unwrap();
    let mut status_raw = Vec::new();
    status_stream.read_to_end(&mut status_raw).await.unwrap();
    let report: StatusReport = serde_json::from_slice(&status_raw).unwrap();
    assert!(report.connected);
    assert_eq!(report.path_kind, "direct");
    assert!(report.total_streams >= 1);

    // Cleanup.
    echo_task.abort();
    server_task.abort();
    socks_task.abort();
    pac_task.abort();
    status_task.abort();
    drop(denied_listener);
    let _ = std::fs::remove_dir_all(&tmp_dir);
    client_ep.close().await;
    server_ep.close().await;
}

#[test]
fn loopback_only_socks_addr_type_check() {
    let addr: SocketAddr = "127.0.0.1:1080".parse().unwrap();
    assert!(addr.ip().is_loopback());
}
