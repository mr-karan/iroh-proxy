use anyhow::{Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN: &[u8] = b"iroh-proxy/1";
pub const PROTOCOL_VERSION: u8 = 1;

pub const CMD_CONNECT_TCP: u8 = 0x01;
pub const CMD_PING: u8 = 0x02;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const MAX_DOMAIN_LEN: usize = 253;
pub const MAX_STATUS_MSG_LEN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(IpAddr),
    Domain(String),
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(d) => write!(f, "{d}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    ConnectTcp { target: TargetAddr, port: u16 },
    Ping,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = 0x00,
    Denied = 0x01,
    DnsFailed = 0x02,
    ConnectFailed = 0x03,
    BadRequest = 0x04,
}

impl Status {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0x00 => Ok(Self::Ok),
            0x01 => Ok(Self::Denied),
            0x02 => Ok(Self::DnsFailed),
            0x03 => Ok(Self::ConnectFailed),
            0x04 => Ok(Self::BadRequest),
            _ => bail!("unknown status byte: {v:#x}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: Status,
    pub message: String,
}

impl Response {
    pub fn ok() -> Self {
        Self {
            status: Status::Ok,
            message: String::new(),
        }
    }

    pub fn err(status: Status, msg: impl Into<String>) -> Self {
        let mut message = msg.into();
        if message.len() > MAX_STATUS_MSG_LEN {
            message.truncate(MAX_STATUS_MSG_LEN);
        }
        Self { status, message }
    }
}

/// Validates and normalizes an ASCII DNS hostname (RFC 1123 subset, no NUL/whitespace/control).
pub fn validate_domain(raw: &str) -> Result<String> {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN {
        bail!("invalid domain length");
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') {
        bail!("invalid leading/trailing dot in domain");
    }
    let mut normalized = String::with_capacity(trimmed.len());
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid domain label length");
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            bail!("domain label cannot start or end with hyphen");
        }
        for &b in bytes {
            if !(b.is_ascii_alphanumeric() || b == b'-') {
                bail!("invalid character in domain");
            }
            normalized.push((b as char).to_ascii_lowercase());
        }
        normalized.push('.');
    }
    normalized.pop();
    Ok(normalized)
}

pub async fn write_request<W: AsyncWrite + Unpin>(w: &mut W, req: &Request) -> Result<()> {
    let mut buf = Vec::with_capacity(64);
    buf.push(PROTOCOL_VERSION);
    match req {
        Request::Ping => {
            buf.push(CMD_PING);
        }
        Request::ConnectTcp { target, port } => {
            if *port == 0 {
                bail!("port 0 is invalid");
            }
            buf.push(CMD_CONNECT_TCP);
            match target {
                TargetAddr::Ip(IpAddr::V4(v4)) => {
                    buf.push(ATYP_IPV4);
                    buf.extend_from_slice(&v4.octets());
                }
                TargetAddr::Ip(IpAddr::V6(v6)) => {
                    buf.push(ATYP_IPV6);
                    buf.extend_from_slice(&v6.octets());
                }
                TargetAddr::Domain(domain) => {
                    let clean = validate_domain(domain)?;
                    let bytes = clean.as_bytes();
                    buf.push(ATYP_DOMAIN);
                    buf.push(bytes.len() as u8);
                    buf.extend_from_slice(bytes);
                }
            }
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_request<R: AsyncRead + Unpin>(r: &mut R) -> Result<Request> {
    let mut header = [0u8; 2];
    r.read_exact(&mut header).await?;
    if header[0] != PROTOCOL_VERSION {
        bail!("unsupported protocol version {}", header[0]);
    }
    match header[1] {
        CMD_PING => Ok(Request::Ping),
        CMD_CONNECT_TCP => {
            let atyp = r.read_u8().await?;
            let target = match atyp {
                ATYP_IPV4 => {
                    let mut octets = [0u8; 4];
                    r.read_exact(&mut octets).await?;
                    TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
                }
                ATYP_IPV6 => {
                    let mut octets = [0u8; 16];
                    r.read_exact(&mut octets).await?;
                    TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
                }
                ATYP_DOMAIN => {
                    let len = r.read_u8().await? as usize;
                    if len == 0 || len > MAX_DOMAIN_LEN {
                        bail!("invalid domain length {len}");
                    }
                    let mut raw = vec![0u8; len];
                    r.read_exact(&mut raw).await?;
                    let s = std::str::from_utf8(&raw)
                        .map_err(|_| anyhow::anyhow!("non-utf8 domain"))?;
                    let clean = validate_domain(s)?;
                    TargetAddr::Domain(clean)
                }
                other => bail!("unsupported address type {other:#x}"),
            };
            let port = r.read_u16().await?;
            if port == 0 {
                bail!("port 0 is invalid");
            }
            Ok(Request::ConnectTcp { target, port })
        }
        other => bail!("unsupported command {other:#x}"),
    }
}

pub async fn write_response<W: AsyncWrite + Unpin>(w: &mut W, resp: &Response) -> Result<()> {
    let msg_bytes = resp.message.as_bytes();
    let len = msg_bytes.len().min(MAX_STATUS_MSG_LEN);
    let mut buf = Vec::with_capacity(4 + len);
    buf.push(PROTOCOL_VERSION);
    buf.push(resp.status as u8);
    buf.extend_from_slice(&(len as u16).to_be_bytes());
    buf.extend_from_slice(&msg_bytes[..len]);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_response<R: AsyncRead + Unpin>(r: &mut R) -> Result<Response> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header).await?;
    if header[0] != PROTOCOL_VERSION {
        bail!("unsupported response version {}", header[0]);
    }
    let status = Status::from_u8(header[1])?;
    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
    if len > MAX_STATUS_MSG_LEN {
        bail!("response message too long ({len} bytes)");
    }
    let mut msg_bytes = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut msg_bytes).await?;
    }
    let message = String::from_utf8_lossy(&msg_bytes).into_owned();
    Ok(Response { status, message })
}

/// Bridges a TCP stream and an Iroh QUIC bidirectional stream with proper half-close vs RST handling.
/// Clean TCP EOF maps to QUIC `finish()`; TCP read error/RST maps to QUIC `reset()` + `stop()`.
pub async fn relay_tcp_and_quic(
    tcp: tokio::net::TcpStream,
    mut quic_send: iroh::endpoint::SendStream,
    mut quic_recv: iroh::endpoint::RecvStream,
) -> (u64, u64) {
    let _ = tcp.set_nodelay(true);
    let (mut tcp_read, mut tcp_write) = tcp.into_split();

    let tcp_to_quic = async {
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = quic_send.finish();
                    return (total, true);
                }
                Ok(n) => {
                    total += n as u64;
                    if quic_send.write_all(&buf[..n]).await.is_err() {
                        return (total, false);
                    }
                }
                Err(_) => {
                    let _ = quic_send.reset(1u32.into());
                    return (total, false);
                }
            }
        }
    };

    let quic_to_tcp = async {
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            match quic_recv.read(&mut buf).await {
                Ok(None) => {
                    let _ = tcp_write.shutdown().await;
                    return (total, true);
                }
                Ok(Some(n)) => {
                    total += n as u64;
                    if tcp_write.write_all(&buf[..n]).await.is_err() {
                        let _ = quic_recv.stop(1u32.into());
                        return (total, false);
                    }
                }
                Err(_) => {
                    return (total, false);
                }
            }
        }
    };

    let ((tx, _), (rx, _)) = tokio::join!(tcp_to_quic, quic_to_tcp);
    (tx, rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_validation() {
        assert_eq!(
            validate_domain("App.EXAMPLE.com.").unwrap(),
            "app.example.com"
        );
        assert_eq!(validate_domain("a-1.home.arpa").unwrap(), "a-1.home.arpa");
        assert!(validate_domain("").is_err());
        assert!(validate_domain(".example.com").is_err());
        assert!(validate_domain("a..b").is_err());
        assert!(validate_domain("-bad.example.com").is_err());
        assert!(validate_domain("bad\0.example.com").is_err());
        assert!(validate_domain("bad host.dev").is_err());
        assert!(validate_domain("bad/path.dev").is_err());
    }

    #[tokio::test]
    async fn request_response_roundtrip() {
        let cases = vec![
            Request::Ping,
            Request::ConnectTcp {
                target: TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10))),
                port: 443,
            },
            Request::ConnectTcp {
                target: TargetAddr::Ip(IpAddr::V6("fd7a:115c:a1e0::1".parse().unwrap())),
                port: 22,
            },
            Request::ConnectTcp {
                target: TargetAddr::Domain("app.example.com".into()),
                port: 443,
            },
        ];
        for req in cases {
            let mut buf = Vec::new();
            write_request(&mut buf, &req).await.unwrap();
            let mut cursor = std::io::Cursor::new(buf);
            let parsed = read_request(&mut cursor).await.unwrap();
            assert_eq!(parsed, req);
        }

        let resp = Response::err(Status::Denied, "not allowed");
        let mut buf = Vec::new();
        write_response(&mut buf, &resp).await.unwrap();
        let mut cursor = std::io::Cursor::new(buf);
        let parsed = read_response(&mut cursor).await.unwrap();
        assert_eq!(parsed, resp);
    }
}
