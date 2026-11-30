use crate::protocol::{Status, TargetAddr, validate_domain};
use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

pub fn status_to_socks5_reply(status: Status) -> u8 {
    match status {
        Status::Ok => REP_SUCCEEDED,
        Status::Denied => REP_NOT_ALLOWED,
        Status::DnsFailed => REP_HOST_UNREACHABLE,
        Status::ConnectFailed => REP_CONNECTION_REFUSED,
        Status::BadRequest => REP_GENERAL_FAILURE,
    }
}

/// Performs RFC 1928 SOCKS5 server-side greeting and request parsing.
/// Any non-SOCKS5 traffic (e.g. HTTP GET/POST from browser DNS rebinding) is immediately rejected.
pub async fn accept_socks5_request(stream: &mut TcpStream) -> Result<(TargetAddr, u16)> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != SOCKS5_VERSION {
        bail!("non-SOCKS5 greeting byte {:#x}", greeting[0]);
    }
    let nmethods = greeting[1] as usize;
    if nmethods == 0 {
        bail!("SOCKS5 greeting had 0 auth methods");
    }
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&AUTH_NONE) {
        let _ = stream
            .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
            .await;
        bail!("client does not offer NO AUTHENTICATION");
    }
    stream.write_all(&[SOCKS5_VERSION, AUTH_NONE]).await?;

    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != SOCKS5_VERSION || req_head[2] != 0x00 {
        send_socks5_reply(stream, REP_GENERAL_FAILURE).await;
        bail!("malformed SOCKS5 request header");
    }
    if req_head[1] != CMD_CONNECT {
        send_socks5_reply(stream, REP_CMD_NOT_SUPPORTED).await;
        bail!("unsupported SOCKS5 command {:#x}", req_head[1]);
    }

    let target = match req_head[3] {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        ATYP_DOMAIN => {
            let len = stream.read_u8().await? as usize;
            let mut raw = vec![0u8; len];
            stream.read_exact(&mut raw).await?;
            let s = match std::str::from_utf8(&raw) {
                Ok(s) => s,
                Err(_) => {
                    send_socks5_reply(stream, REP_GENERAL_FAILURE).await;
                    bail!("non-utf8 SOCKS5 domain");
                }
            };
            match validate_domain(s) {
                Ok(clean) => TargetAddr::Domain(clean),
                Err(e) => {
                    send_socks5_reply(stream, REP_GENERAL_FAILURE).await;
                    return Err(e);
                }
            }
        }
        other => {
            send_socks5_reply(stream, REP_ATYP_NOT_SUPPORTED).await;
            bail!("unsupported SOCKS5 address type {other:#x}");
        }
    };

    let port = stream.read_u16().await?;
    if port == 0 {
        send_socks5_reply(stream, REP_GENERAL_FAILURE).await;
        bail!("SOCKS5 port 0 is invalid");
    }

    Ok((target, port))
}

pub async fn send_socks5_reply(stream: &mut TcpStream, rep: u8) {
    let reply = [SOCKS5_VERSION, rep, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
    let _ = stream.write_all(&reply).await;
    let _ = stream.flush().await;
}

/// Performs RFC 1928 SOCKS5 client handshake (used by `iroh-proxy dial` for SSH ProxyCommand).
pub async fn dial_via_socks5(proxy_addr: SocketAddr, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .with_context(|| format!("failed to connect to local SOCKS5 proxy at {proxy_addr}"))?;
    let _ = stream.set_nodelay(true);

    // Greeting: SOCKS5, 1 method, NO AUTH
    stream
        .write_all(&[SOCKS5_VERSION, 1, AUTH_NONE])
        .await
        .context("failed to write SOCKS5 greeting")?;
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .context("failed to read SOCKS5 greeting response")?;
    if resp != [SOCKS5_VERSION, AUTH_NONE] {
        bail!("SOCKS5 proxy rejected no-auth greeting: {resp:?}");
    }

    // Request
    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[SOCKS5_VERSION, CMD_CONNECT, 0x00]);
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(ATYP_IPV4);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(ATYP_IPV6);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let clean = validate_domain(host)?;
        let bytes = clean.as_bytes();
        req.push(ATYP_DOMAIN);
        req.push(bytes.len() as u8);
        req.extend_from_slice(bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS5_VERSION {
        bail!("invalid SOCKS5 response version {}", head[0]);
    }
    if head[1] != REP_SUCCEEDED {
        bail!("SOCKS5 connect failed with reply code {:#x}", head[1]);
    }
    // Consume BND.ADDR + BND.PORT
    match head[3] {
        ATYP_IPV4 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        ATYP_IPV6 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        ATYP_DOMAIN => {
            let len = stream.read_u8().await? as usize;
            let mut skip = vec![0u8; len + 2];
            stream.read_exact(&mut skip).await?;
        }
        other => bail!("invalid SOCKS5 BND.ATYP {other:#x}"),
    }

    Ok(stream)
}
